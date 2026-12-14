# CyberPort Scanner Enterprise 개발 일지 (Development Log)

> 프로젝트: **CyberPort Scanner Enterprise** (고성능 분산 다중 대역 네트워크 포트 점검 및 보안 진단 시스템)  
> 최종 갱신일: **2026-12-14**

---

## 📋 버전 히스토리 요약

| 버전 | 일자 | 주요 마일스톤 |
|---|---|---|
| **v1.0.0** | 2026-10-29 | 비동기 포트 스캔 엔진, Graphite Dark GUI, 다중 시트 엑셀 보고서 구현 |
| **v1.1.0** | 2026-11-23 | PyInstaller 단독 실행 배포판(`--onefile`), 전용 아이콘(`app.ico`), 동적 로그 경로 처리 |
| **v2.0.0** | 2026-12-07 | Ed25519 오프라인 라이선스 & 시간 조작 방지, 본사 관리자 도구, Windows 설치 마법사(`Setup.exe`) |
| **v2.1.0** | 2026-12-14 | 근거 기반 배너/서비스 판별, ICMP+TCP 병렬 생존 탐색, 전수조사 1단계 생략, GitHub 형상관리 정비 |

---

## 📅 상세 개발 내역

### [2026-10-29] v1.0.0 — 초기 아키텍처 및 핵심 기능 구현
* **스캔 엔진 (`scanner.py`)**
  * `asyncio` 기반 고성능 비동기 TCP/UDP 다중 대역(CIDR) 스캐너 구축.
  * 5종 스캔 프로필(`Turbo`, `Fast`, `Normal`, `Deep`, `Custom`) 및 UDP 서비스 전용 바이너리 프로브(DNS, NTP, SNMP, NetBIOS, TFTP, IKE, Syslog) 구현.
  * 역방향 DNS 조회 캐싱 및 실시간 로그 파일(`scanner.log`) 기록.
* **엔터프라이즈 GUI (`app.py`)**
  * Charcoal/Graphite 다크 테마 적용, 2단계 실시간 진행률 게이지 및 속도(pps)/잔여시간(ETA) 표시.
  * 대역별 탭 자동 분리, 스마트 포트 카탈로그 및 추가 포트 입력 시 중복 체크박스 자동 해제 UX 구현.
* **엑셀 보고서 (`excel_reporter.py`)**
  * 표지 요약 시트(하이퍼링크·통계) + 대역별 상세 결과 시트 자동 생성(`.xlsx`).

---

### [2026-11-23] v1.1.0 — PyInstaller 배포판 구성
* **단독 실행 패키징**: `CyberPortScanner.spec` 및 원클릭 빌드 스크립트(`build_release.bat`) 작성.
* **전용 아이콘 제작**: Pillow로 멀티사이즈(16×16 ~ 256×256) 사이버 레이더 스타일 `app.ico` 생성 및 타이틀바/EXE 적용.
* **실행 경로 보정**: PyInstaller `sys.frozen` 환경에서도 실행 파일과 동일한 폴더에 `scanner.log`가 저장되도록 `get_base_dir()` / `get_resource_path()` 유틸리티 적용.
* **용량 최적화**: 미사용 대형 패키지(`pandas`, `scipy`, `sklearn`, `matplotlib`) 제외 처리.

---

### [2026-12-07] v2.0.0 — 오프라인 라이선스 · 관리자 도구 · Windows 설치 마법사
> **배경**: 컨설턴트 철수 후 고객사가 추가 확인을 위해 프로그램 제공을 요청함에 따라, 폐쇄망/오프라인 환경에서도 기간 제한 및 시간 우회 방지가 가능한 배포 체계로 전면 업그레이드.

* **Ed25519 전자서명 라이선스 모듈 (`license_manager.py`)**
  * 비대칭 키 서명(Ed25519) 채택: 고객사 배포판에는 **공개키(`PUBLIC_KEY_PEM`)만 내장**, 본사만 **개인키(`admin_keys/private_key.pem`)** 보관하여 `license.lic` 위변조 원천 차단.
  * 고객사 편의를 위해 PC 귀속(HWID) 미적용, `license.lic` 파일 복사/붙여넣기 및 UI 파일 불러오기 지원.
  * 권한이 제한된 PC에서도 오류가 나지 않도록 `%LOCALAPPDATA%` 접근 실패 시 폴백 경로 처리 적용.
* **다층 PC 시간 조작(롤백) 방지 구현**
  1. **이중 High-Water Mark 저장**: Windows 레지스트리(`HKCU\Software\CyberPortScanner\Runtime`) + 숨김 파일(`%LOCALAPPDATA%\CyberPortScanner\.sys_state.dat`)에 HMAC-SHA256 서명된 최종 실행 시각을 동시 저장·교차 검증.
  2. **발급 일시 하한선 체크**: 현재 PC 시각이 `issued_at`보다 과거인 경우 차단.
  3. **Windows OS 시스템 파일 타임스탬프 교차 검증**: 이벤트 로그(`System.evtx` 등) 및 OS 경로의 최신 수정 시각과 비교하여 저장소 삭제 후 시간 되돌리기 차단.
  4. **실행 중 재검증**: 앱 시작 시, 매 60초 주기, `[스캔 시작]` 및 `[엑셀 저장]` 시점에 재검증.
  5. **정상 복구**: 잠금 상태를 `license_id` 단위로 관리하여 본사에서 새 `license.lic` 재발급 시 깔끔하게 연장/복구 가능.
* **본사 관리자 전용 도구 (`license_admin.py` → `LicenseManager.exe`)**
  * `고객사 기간제(CLIENT)` / `본사 내부용 무제한(INTERNAL)` / `해지용(REVOKED)` 라이선스 발급 UI 구축.
  * 기존 `.lic` 파일 서명 검증/상세 조회 및 발급 이력(`issued_history.json`) 관리 탭 구현.
* **Windows 정식 설치 마법사 (`installer_app.py` → `CyberPortScanner_Setup.exe`, `installer.iss`)**
  * PyInstaller `--onedir` 방식으로 전환하여 설치 시 실행 파일(`CyberPortScanner.exe`)과 `_internal/` DLL 모듈만 배치하고 **`.py` 소스코드 비노출** 유지.
  * 같은 폴더의 `license.lic` 자동 감지·동시 복사, 바탕화면/시작메뉴 바로가기 생성, Windows 제어판 `앱 및 기능` 제거 등록 지원.
* **UI/UX 및 운영 정책 반영**
  * Windows HiDPI 배율(125%/150%)에서 설치 마법사 하단 `[설치 시작]` 버튼이 잘리던 문제 수정(Footer 우선 고정 배치 + 위젯 크기 기반 창 높이 자동 계산).
  * 고객사 재요청 유발 방지를 위해 정상 인증 상태에서는 상단 배지 및 라이선스 창에 **남은 일수(D-Day) 및 만료일을 노출하지 않고 `인증됨`으로만 표시**하도록 개선.

---

### [2026-12-14] v2.1.0 — 스캔 정확도 고도화 · 생존 탐색 개선 · GitHub 형상관리 정비
* **근거 기반 서비스 판별 로직 도입 (`scanner.py`, `app.py`, `excel_reporter.py`)**
  * **문제점**: `7000`, `8000`, `9000` 등 실제 배너 응답이 없는 포트에 대해서도 `COMMON_SERVICES` 사전값이나 `"HTTP Server (Active)"`를 강제로 출력하던 오탐 발생.
  * **개선**: `grab_banner()`의 가짜 배너 폴백을 전면 제거하고, `identify_verified_service()`를 신설하여 실제 수신된 배너/프로브 시그니처(`SSH-`, `HTTP/`, `[SSL]`, `FTP`, `SMTP`, `POP3`, `IMAP`, `MySQL`, `Redis`, `VNC`, UDP 프로브 응답 등)와 일치할 때만 서비스명을 표시. 미응답 또는 시그니처 불일치 시 `서비스` 컬럼을 **빈칸(`""`)**으로 정확히 표기.
* **1단계 호스트 생존 탐색 정확도·속도 대폭 개선 (`scanner.py`)**
  * **문제점**: 1단계가 7개 TCP 포트(`80, 443, 445, 135, 22, 3389, 8080`)만 순차(타임아웃 0.35초 고정) 확인하여, ICMP Ping(TTL)은 통하지만 위 7개 포트를 DROP하는 호스트가 누락되는 현상(예: 10대 중 7대만 탐지) 발생.
  * **개선**: Windows 네이티브 **ICMP Ping(`iphlpapi.dll` `IcmpSendEcho`, 관리자 권한·서브프로세스 불필요)** + **TCP 7개 포트 병렬 탐색**으로 업그레이드. 어느 하나라도 응답 시 즉시 활성 판정 및 잔여 프로브 취소, 사용자 설정 `Timeout` 반영(0.3~1.5초).
* **전체 호스트 전수조사 시 1단계 자동 생략 (`scanner.py`, `app.py`)**
  * `전체 호스트 상세점검` 선택 시 어차피 전체 IP를 스캔하므로 불필요한 1단계 중복 탐색을 자동으로 건너뛰도록 엔진 및 UI 체크박스 연동.
* **GitHub 형상관리 정비 (`.gitignore`, `README.md`)**
  * `admin_keys/`(개인키), `release/`(바이너리), `build/`, `dist/`, `__pycache__/`, `*.log`, `*.xlsx`, `~$*` 등 보안·임시·대용량 파일 `.gitignore` 등록 및 구버전 백업 정리.
  * `README.md`에 저장소 신규 클론 환경에서 Ed25519 키 쌍을 새로 생성하고 공개키를 반영·재빌드하는 절차 문서화.

---

## 🛠️ 향후 개선 아이디어 (Backlog)
* [ ] 스캔 결과 실시간 검색/필터링 기능 (IP, 포트, 서비스명, 상태별 필터)
* [ ] 이전 스캔 결과 JSON/CSV 저장 및 재불러오기(비교 분석) 기능
* [ ] SSL/TLS 인증서 상세 정보(발급자, 만료일, 취약 TLS 버전) 배너 수집 강화
* [ ] IPv6 대역 스캔 지원 및 다중 NIC 환경 인터페이스 선택 옵션
