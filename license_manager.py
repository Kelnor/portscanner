import os
import sys
import json
import hmac
import time
import shutil
import base64
import ctypes
import hashlib
from dataclasses import dataclass
from datetime import datetime
from typing import Optional, Dict, Any, Tuple

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

if sys.platform == "win32":
    import winreg
else:
    winreg = None

# ==============================================================================
# Embedded Ed25519 Public Key (Verification Only - Private Key is HQ Only)
# ==============================================================================
PUBLIC_KEY_PEM = b"""-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEATxdRXJ51MGGnZ1SEUdIt4YdZtZEdXP4WEyZkgCPD2wY=
-----END PUBLIC KEY-----
"""

# Internal HMAC key for local anti-rollback state integrity
_STATE_HMAC_SECRET = b"CyberPortScanner::Enterprise::AntiRollback::v1::9f8a7c6e"

LICENSE_FILENAME = "license.lic"
REG_SUBKEY = r"Software\CyberPortScanner\Runtime"
REG_VALUE_NAME = "SysCacheState"

# Tolerances
CLOCK_BACKWARD_TOLERANCE_SEC = 300       # 5 minutes tolerance for minor NTP drift
OS_FILE_BACKWARD_TOLERANCE_SEC = 86400   # 24 hours tolerance for OS log mtime comparison


def get_app_base_dir() -> str:
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


def get_local_appdata_dir() -> str:
    candidates = [
        os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "CyberPortScanner"),
        os.path.join(get_app_base_dir(), ".runtime_state"),
    ]
    for path in candidates:
        try:
            os.makedirs(path, exist_ok=True)
            return path
        except OSError:
            continue
    return get_app_base_dir()


def _canonical_json(data: Dict[str, Any]) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _parse_iso(dt_str: Optional[str]) -> Optional[datetime]:
    if not dt_str:
        return None
    try:
        return datetime.fromisoformat(dt_str)
    except ValueError:
        return None


def sign_license_payload(payload: Dict[str, Any], private_key_pem: bytes) -> Dict[str, Any]:
    """Sign a license payload using HQ's Ed25519 private key."""
    private_key = serialization.load_pem_private_key(private_key_pem, password=None)
    if not isinstance(private_key, ed25519.Ed25519PrivateKey):
        raise ValueError("Ed25519 개인키 형식이 올바르지 않습니다.")
    raw = _canonical_json(payload)
    sig = private_key.sign(raw)
    return {
        "version": 1,
        "payload": payload,
        "signature": base64.b64encode(sig).decode("ascii"),
    }


def verify_license_signature(doc: Dict[str, Any], public_key_pem: bytes = PUBLIC_KEY_PEM) -> Tuple[bool, str]:
    """Verify Ed25519 signature of a parsed license document."""
    if not isinstance(doc, dict) or "payload" not in doc or "signature" not in doc:
        return False, "라이선스 파일 구조가 올바르지 않습니다."
    try:
        pub_key = serialization.load_pem_public_key(public_key_pem)
        raw = _canonical_json(doc["payload"])
        sig = base64.b64decode(doc["signature"])
        pub_key.verify(sig, raw)
        return True, "OK"
    except InvalidSignature:
        return False, "라이선스 전자서명이 유효하지 않습니다 (위변조 감지)."
    except Exception as e:
        return False, f"라이선스 서명 검증 중 오류: {e}"


@dataclass
class LicenseStatus:
    valid: bool
    code: str
    message: str
    license_type: str = ""
    customer: str = ""
    license_id: str = ""
    issued_at: Optional[datetime] = None
    expires_at: Optional[datetime] = None
    days_remaining: Optional[int] = None
    note: str = ""
    license_path: str = ""


class AntiRollbackStore:
    """
    Dual-storage HMAC-signed High-Water Mark store to prevent PC clock rollback.
    Stores signed state in both:
      1) Windows Registry (HKCU\\Software\\CyberPortScanner\\Runtime)
      2) Hidden file (%LOCALAPPDATA%\\CyberPortScanner\\.sys_state.dat)
    """

    def __init__(self):
        self.file_path = os.path.join(get_local_appdata_dir(), ".sys_state.dat")

    def _encode_state(self, state: Dict[str, Any]) -> str:
        raw = _canonical_json(state)
        mac = hmac.new(_STATE_HMAC_SECRET, raw, hashlib.sha256).hexdigest()
        envelope = {"s": state, "m": mac}
        return base64.b64encode(_canonical_json(envelope)).decode("ascii")

    def _decode_state(self, blob: str) -> Optional[Dict[str, Any]]:
        try:
            decoded = json.loads(base64.b64decode(blob.encode("ascii")).decode("utf-8"))
            state = decoded.get("s")
            mac = decoded.get("m")
            if not isinstance(state, dict) or not isinstance(mac, str):
                return None
            expected = hmac.new(_STATE_HMAC_SECRET, _canonical_json(state), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(mac, expected):
                return None
            return state
        except Exception:
            return None

    def _read_registry(self) -> Tuple[bool, Optional[Dict[str, Any]]]:
        """Returns (exists, decoded_state)."""
        if winreg is None:
            return False, None
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, REG_SUBKEY, 0, winreg.KEY_READ) as key:
                val, _ = winreg.QueryValueEx(key, REG_VALUE_NAME)
                return True, self._decode_state(str(val))
        except FileNotFoundError:
            return False, None
        except Exception:
            return False, None

    def _write_registry(self, blob: str) -> None:
        if winreg is None:
            return
        try:
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, REG_SUBKEY) as key:
                winreg.SetValueEx(key, REG_VALUE_NAME, 0, winreg.REG_SZ, blob)
        except Exception:
            pass

    def _read_file(self) -> Tuple[bool, Optional[Dict[str, Any]]]:
        """Returns (exists, decoded_state)."""
        if not os.path.exists(self.file_path):
            return False, None
        try:
            with open(self.file_path, "r", encoding="ascii") as f:
                blob = f.read().strip()
            return True, self._decode_state(blob)
        except Exception:
            return True, None

    def _write_file(self, blob: str) -> None:
        try:
            # Remove hidden attribute before overwriting on Windows
            if sys.platform == "win32" and os.path.exists(self.file_path):
                ctypes.windll.kernel32.SetFileAttributesW(self.file_path, 0x80)  # FILE_ATTRIBUTE_NORMAL
            with open(self.file_path, "w", encoding="ascii") as f:
                f.write(blob)
            if sys.platform == "win32":
                ctypes.windll.kernel32.SetFileAttributesW(self.file_path, 0x02)  # FILE_ATTRIBUTE_HIDDEN
        except Exception:
            pass

    def read_both(self) -> Tuple[Optional[Dict[str, Any]], bool]:
        """
        Reads both stores and checks consistency.
        Returns (merged_state_or_None, tamper_detected).
        """
        reg_exists, reg_state = self._read_registry()
        file_exists, file_state = self._read_file()

        # First run ever on this PC
        if not reg_exists and not file_exists:
            return None, False

        # One store was deleted manually or corrupted
        if winreg is not None:
            if reg_exists != file_exists:
                valid_one = reg_state or file_state
                return valid_one, True
            if (reg_exists and reg_state is None) or (file_exists and file_state is None):
                valid_one = reg_state or file_state
                return valid_one, True
        else:
            if file_exists and file_state is None:
                return None, True

        # Merge taking the strictest values (highest timestamp, OR tamper flag)
        states = [s for s in (reg_state, file_state) if s is not None]
        if not states:
            return None, True

        latest = max(states, key=lambda s: float(s.get("max_ts", 0)))
        merged = dict(latest)
        merged["max_ts"] = max(float(s.get("max_ts", 0)) for s in states)
        merged["tampered"] = any(bool(s.get("tampered", False)) for s in states)
        return merged, False

    def write_both(self, state: Dict[str, Any]) -> None:
        blob = self._encode_state(state)
        self._write_registry(blob)
        self._write_file(blob)


def _get_latest_os_file_timestamp(reference_ts: float) -> float:
    """
    Inspect standard Windows OS paths that are continuously updated by the OS.
    If the user rolls back the PC clock, these files will have mtimes in the 'future'
    relative to the rolled-back PC clock.
    """
    candidates = []
    if sys.platform == "win32":
        sys_root = os.environ.get("SystemRoot", r"C:\Windows")
        local_app = os.environ.get("LOCALAPPDATA", "")
        user_profile = os.environ.get("USERPROFILE", "")
        candidates.extend([
            os.path.join(sys_root, "System32", "winevt", "Logs", "System.evtx"),
            os.path.join(sys_root, "System32", "winevt", "Logs", "Application.evtx"),
            os.path.join(sys_root, "System32", "winevt", "Logs", "Security.evtx"),
            os.path.join(sys_root, "Temp"),
            os.path.join(local_app, "Temp") if local_app else "",
            os.path.join(user_profile, "NTUSER.DAT") if user_profile else "",
        ])

    max_mtime = 0.0
    # Ignore wildly corrupted timestamps (> 2099)
    max_sane_ts = 4102444800.0
    for p in candidates:
        if not p:
            continue
        try:
            st = os.stat(p)
            mt = float(st.st_mtime)
            if 1577836800.0 < mt < max_sane_ts:  # After 2020-01-01 and sane
                if mt > max_mtime:
                    max_mtime = mt
        except Exception:
            continue
    return max_mtime


class LicenseManager:
    def __init__(self):
        self.store = AntiRollbackStore()

    def get_primary_license_path(self) -> str:
        return os.path.join(get_app_base_dir(), LICENSE_FILENAME)

    def get_fallback_license_path(self) -> str:
        return os.path.join(get_local_appdata_dir(), LICENSE_FILENAME)

    def find_license_file(self) -> Optional[str]:
        primary = self.get_primary_license_path()
        if os.path.isfile(primary):
            return primary
        fallback = self.get_fallback_license_path()
        if os.path.isfile(fallback):
            return fallback
        return None

    def inspect_license_file(self, path: str) -> LicenseStatus:
        """Read-only signature & metadata inspection (does not mutate anti-rollback state)."""
        if not path or not os.path.isfile(path):
            return LicenseStatus(
                valid=False,
                code="MISSING",
                message=f"라이선스 파일({LICENSE_FILENAME})을 찾을 수 없습니다.",
                license_path=path or "",
            )
        try:
            with open(path, "r", encoding="utf-8") as f:
                doc = json.load(f)
        except Exception as e:
            return LicenseStatus(
                valid=False,
                code="INVALID_FORMAT",
                message=f"라이선스 파일을 읽을 수 없습니다: {e}",
                license_path=path,
            )

        sig_ok, sig_msg = verify_license_signature(doc)
        if not sig_ok:
            return LicenseStatus(
                valid=False,
                code="INVALID_SIGNATURE",
                message=sig_msg,
                license_path=path,
            )

        payload = doc["payload"]
        lic_type = str(payload.get("license_type", "CLIENT")).upper()
        customer = str(payload.get("customer", "Unknown"))
        lic_id = str(payload.get("license_id", ""))
        issued_at = _parse_iso(payload.get("issued_at"))
        expires_at = _parse_iso(payload.get("expires_at"))
        note = str(payload.get("note", ""))

        if lic_type == "REVOKED":
            return LicenseStatus(
                valid=False,
                code="REVOKED",
                message="본사 관리자에 의해 해지(사용 중지)된 라이선스입니다.",
                license_type=lic_type,
                customer=customer,
                license_id=lic_id,
                issued_at=issued_at,
                expires_at=expires_at,
                note=note,
                license_path=path,
            )

        if lic_type == "INTERNAL":
            return LicenseStatus(
                valid=True,
                code="VALID_INTERNAL",
                message=f"본사 내부용 무제한 라이선스 ({customer})",
                license_type=lic_type,
                customer=customer,
                license_id=lic_id,
                issued_at=issued_at,
                expires_at=None,
                days_remaining=None,
                note=note,
                license_path=path,
            )

        now = datetime.now()
        if expires_at is None:
            return LicenseStatus(
                valid=False,
                code="INVALID_FORMAT",
                message="기간제 라이선스에 만료 일시가 누락되어 있습니다.",
                license_type=lic_type,
                customer=customer,
                license_id=lic_id,
                issued_at=issued_at,
                note=note,
                license_path=path,
            )

        delta = expires_at - now
        days_left = delta.days + (1 if delta.seconds > 0 and delta.days >= 0 else 0)
        if now > expires_at:
            return LicenseStatus(
                valid=False,
                code="EXPIRED",
                message=f"라이선스 사용 기간이 만료되었습니다 (만료일: {expires_at.strftime('%Y-%m-%d %H:%M:%S')}).",
                license_type=lic_type,
                customer=customer,
                license_id=lic_id,
                issued_at=issued_at,
                expires_at=expires_at,
                days_remaining=0,
                note=note,
                license_path=path,
            )

        return LicenseStatus(
            valid=True,
            code="VALID_CLIENT",
            message=f"정상 인증된 라이선스입니다 ({customer}).",
            license_type=lic_type,
            customer=customer,
            license_id=lic_id,
            issued_at=issued_at,
            expires_at=expires_at,
            days_remaining=max(0, days_left),
            note=note,
            license_path=path,
        )

    def verify(self) -> LicenseStatus:
        """
        Full runtime verification including Ed25519 signature, expiration,
        and multi-layer PC clock rollback protection.
        """
        lic_path = self.find_license_file()
        if not lic_path:
            return LicenseStatus(
                valid=False,
                code="MISSING",
                message=(
                    f"라이선스 파일({LICENSE_FILENAME})이 존재하지 않습니다.\n"
                    f"본사에서 발급받은 {LICENSE_FILENAME} 파일을 프로그램 폴더에 복사하거나\n"
                    f"[라이선스 파일 불러오기] 버튼을 통해 등록해주세요."
                ),
                license_path=self.get_primary_license_path(),
            )

        status = self.inspect_license_file(lic_path)
        if status.code in ("INVALID_FORMAT", "INVALID_SIGNATURE", "REVOKED"):
            return status

        # Internal HQ license bypasses expiration & rollback lock
        if status.license_type == "INTERNAL":
            return status

        now_ts = time.time()
        now_dt = datetime.fromtimestamp(now_ts)

        # Layer 1: Check license issued_at lower bound
        if status.issued_at is not None:
            issued_ts = status.issued_at.timestamp()
            if now_ts < issued_ts - CLOCK_BACKWARD_TOLERANCE_SEC:
                return LicenseStatus(
                    valid=False,
                    code="CLOCK_ROLLBACK",
                    message=(
                        "PC 시스템 시간이 라이선스 발급 시점보다 과거로 설정되어 있습니다.\n"
                        "PC 시간을 현재 시각으로 복원한 후 다시 실행해주세요."
                    ),
                    license_type=status.license_type,
                    customer=status.customer,
                    license_id=status.license_id,
                    issued_at=status.issued_at,
                    expires_at=status.expires_at,
                    days_remaining=0,
                    note=status.note,
                    license_path=lic_path,
                )

        # Layer 2: Dual High-Water Mark (Registry + Hidden File) anti-rollback check
        prev_state, storage_tampered = self.store.read_both()
        is_new_license_id = (
            prev_state is not None
            and prev_state.get("license_id") != status.license_id
        )

        # If a brand-new renewed license from HQ is installed, reset prior lock for the new ID
        if is_new_license_id:
            prev_state = None
            storage_tampered = False

        if storage_tampered:
            # Persist tamper flag for this license_id
            lock_state = {
                "license_id": status.license_id,
                "max_ts": max(now_ts, float((prev_state or {}).get("max_ts", now_ts))),
                "tampered": True,
            }
            self.store.write_both(lock_state)
            return LicenseStatus(
                valid=False,
                code="CLOCK_TAMPERED",
                message=(
                    "라이선스 시간 무결성 데이터 변조가 감지되어 사용이 차단되었습니다.\n"
                    "정상적인 재사용을 위해 본사 담당자에게 신규 라이선스 발급을 요청해주세요."
                ),
                license_type=status.license_type,
                customer=status.customer,
                license_id=status.license_id,
                issued_at=status.issued_at,
                expires_at=status.expires_at,
                days_remaining=0,
                note=status.note,
                license_path=lic_path,
            )

        if prev_state is not None:
            if prev_state.get("tampered"):
                return LicenseStatus(
                    valid=False,
                    code="CLOCK_TAMPERED",
                    message=(
                        "이전 실행에서 PC 시간 조작 또는 데이터 변조가 감지되어 잠금 상태입니다.\n"
                        "본사 담당자에게 신규 라이선스(license.lic) 발급을 요청해주세요."
                    ),
                    license_type=status.license_type,
                    customer=status.customer,
                    license_id=status.license_id,
                    issued_at=status.issued_at,
                    expires_at=status.expires_at,
                    days_remaining=0,
                    note=status.note,
                    license_path=lic_path,
                )

            max_seen_ts = float(prev_state.get("max_ts", 0))
            if now_ts < max_seen_ts - CLOCK_BACKWARD_TOLERANCE_SEC:
                # Clock rolled back! Mark tampered for this license_id
                lock_state = {
                    "license_id": status.license_id,
                    "max_ts": max_seen_ts,
                    "tampered": True,
                }
                self.store.write_both(lock_state)
                last_dt_str = datetime.fromtimestamp(max_seen_ts).strftime("%Y-%m-%d %H:%M:%S")
                return LicenseStatus(
                    valid=False,
                    code="CLOCK_ROLLBACK",
                    message=(
                        f"PC 시스템 시간이 과거로 변경된 것이 감지되어 사용이 차단되었습니다.\n"
                        f"(마지막 정상 실행 시각: {last_dt_str})\n"
                        f"PC 시간을 정상화한 후 본사에 신규 라이선스 발급을 요청해주세요."
                    ),
                    license_type=status.license_type,
                    customer=status.customer,
                    license_id=status.license_id,
                    issued_at=status.issued_at,
                    expires_at=status.expires_at,
                    days_remaining=0,
                    note=status.note,
                    license_path=lic_path,
                )

        # Layer 3: Windows OS System File Timestamp Cross-Check
        os_latest_ts = _get_latest_os_file_timestamp(now_ts)
        if os_latest_ts > 0 and now_ts < os_latest_ts - OS_FILE_BACKWARD_TOLERANCE_SEC:
            lock_state = {
                "license_id": status.license_id,
                "max_ts": max(now_ts, os_latest_ts),
                "tampered": True,
            }
            self.store.write_both(lock_state)
            return LicenseStatus(
                valid=False,
                code="CLOCK_ROLLBACK",
                message=(
                    "OS 시스템 파일 시간 기록과 현재 PC 시간이 일치하지 않습니다.\n"
                    "PC 시간을 과거로 조작한 것으로 감지되어 사용이 차단되었습니다."
                ),
                license_type=status.license_type,
                customer=status.customer,
                license_id=status.license_id,
                issued_at=status.issued_at,
                expires_at=status.expires_at,
                days_remaining=0,
                note=status.note,
                license_path=lic_path,
            )

        # Layer 4: Expiration check (using effective max timestamp)
        effective_ts = max(now_ts, float((prev_state or {}).get("max_ts", now_ts)))
        effective_dt = datetime.fromtimestamp(effective_ts)
        if status.expires_at and effective_dt > status.expires_at:
            # Update high-water mark so rolling back later cannot revive it
            self.store.write_both({
                "license_id": status.license_id,
                "max_ts": effective_ts,
                "tampered": False,
            })
            return LicenseStatus(
                valid=False,
                code="EXPIRED",
                message=(
                    f"라이선스 사용 기간이 만료되었습니다.\n"
                    f"만료 일시: {status.expires_at.strftime('%Y-%m-%d %H:%M:%S')}\n"
                    f"추가 점검이 필요한 경우 본사 담당자에게 기간 연장 라이선스(license.lic)를 요청해주세요."
                ),
                license_type=status.license_type,
                customer=status.customer,
                license_id=status.license_id,
                issued_at=status.issued_at,
                expires_at=status.expires_at,
                days_remaining=0,
                note=status.note,
                license_path=lic_path,
            )

        # All checks passed -> advance High-Water Mark in both stores
        self.store.write_both({
            "license_id": status.license_id,
            "max_ts": effective_ts,
            "tampered": False,
        })
        return status

    def install_license_file(self, src_path: str) -> Tuple[bool, str]:
        """Validate a license file and copy it into the app directory (or LocalAppData fallback)."""
        check = self.inspect_license_file(src_path)
        if check.code in ("MISSING", "INVALID_FORMAT", "INVALID_SIGNATURE"):
            return False, check.message

        primary = self.get_primary_license_path()
        try:
            if os.path.abspath(src_path) != os.path.abspath(primary):
                shutil.copy2(src_path, primary)
            return True, primary
        except PermissionError:
            # If installed under C:\Program Files without admin rights, save to LocalAppData
            fallback = self.get_fallback_license_path()
            try:
                if os.path.abspath(src_path) != os.path.abspath(fallback):
                    shutil.copy2(src_path, fallback)
                return True, fallback
            except Exception as e:
                return False, f"라이선스 파일 저장 실패: {e}"
        except Exception as e:
            return False, f"라이선스 파일 복사 실패: {e}"
