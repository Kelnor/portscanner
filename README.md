# CyberPort Scanner Enterprise

고성능 분산 다중 대역 네트워크 포트 점검 및 보안 진단 시스템

---

## 핵심 기능

1. **다중 대역 및 CIDR 서브넷 지원**:
   - 단일 IP, C클래스 (`/24`), B클래스 (`/16`), A클래스 (`/8`) 등 임의의 CIDR 대역을 쉼표(`,`) 또는 줄바꿈으로 복수 입력 가능.
   - 빠른 원클릭 대역 프리셋 (`C클래스`, `다중 대역`, `로컬호스트`).

2. **다양한 스캔 모드 및 프로필 (Scan Profiles)**:
   - **초고속 스캔 (Turbo)**: 대규모 대역에서 가장 빠르게 활성 호스트 및 주요 포트 식별 (동시성: 400, 타임아웃: 0.3s)
   - **고속 스캔 (Fast - 권장)**: 속도와 정밀도의 최적 균형을 제공하는 표준 권장 모드 (동시성: 250, 타임아웃: 0.6s)
   - **기본 스캔 (Normal)**: 상세 배너 수집과 역방향 DNS 조회를 포함한 표준 점검 (동시성: 100, 타임아웃: 1.0s)
   - **정밀 스캔 (Deep)**: 네트워크 부하를 최소화하며 심층 서비스 배너 및 SSL 분석 수행 (동시성: 40, 타임아웃: 2.0s)
   - **사용자 지정 (Custom)**: 동시성, 타임아웃, 호스트 탐색을 사용자가 직접 수동 설정

3. **스캔 기법 및 프로토콜 지원 (TCP / UDP)**:
   - **프로토콜 선택**: `TCP`, `UDP`, `TCP + UDP` 동시 점검 지원
   - **스캔 기법**:
     - `TCP Connect (표준)`: OS 표준 3-Way Handshake를 이용한 가장 신뢰도 높은 스캔 방식
     - `TCP SYN (스텔스 반개방)`: SYN 패킷을 통한 반개방 스캔 (로그 최소화)
     - `UDP Service Probe`: DNS, SNMP, NTP, NetBIOS, TFTP, Syslog, IKE 등 전용 바이너리 프로브 전송
     - `TCP + UDP (통합 점검)`: TCP 연결 및 UDP 서비스 프로브를 동시 수행
     - `TCP XMAS / FIN (방화벽 진단)`: RFC 793 비정상 플래그 조합을 통한 침입차단 규칙 점검

4. **스마트 포트 카탈로그 & 중복 범위 자동 해제**:
   - `Top 20`, `Top 100`, `Web`, `DB`, `Admin`, `UDP 주요` 프리셋 제공.
   - **중복 범위 자동 해제 UX**: 기타 추가 포트(예: `1-65535` 또는 `80, 443`) 입력 시, 해당 범위에 포함되는 카탈로그 체크박스가 자동으로 해제되어 중복 스캔 방지 및 고유 포트 수 정확 산출.

5. **엔터프라이즈 그래파이트 다크 테마**:
   - 가독성이 뛰어난 차콜/그래파이트 다크 테마 적용.
   - 2단계 실시간 진행률 게이지(1단계: 호스트 생존 탐색 -> 2단계: 포트 정밀 점검) 및 속도(pps), 남은 시간(ETA) 표시.
   - 점검 대역 수, 활성 호스트, 오픈 포트, 스캔 속도, 프로토콜 상태 카드.

6. **대역별 탭 분리 & 상세 테이블**:
   - **종합 요약 탭**: 전체 점검 대역 요약 및 더블클릭 시 해당 대역 상세 탭으로 즉시 이동.
   - **대역별 개별 탭**: 가로/세로 듀얼 스크롤바가 적용된 고성능 테이블.
   - 테이블 컬럼: `No`, `IP 주소`, `호스트명`, `포트`, `프로토콜`, `상태`, `서비스명`, `배너 / 상세`, `RTT`, `점검 일시`

7. **다중 시트 엑셀 보고서 생성 (`.xlsx`)**:
   - 표지 요약 시트(하이퍼링크 및 통계) + 대역별 상세 결과 시트로 분리된 고품질 보고서 생성.

---

## 🚀 설치 및 실행 방법

### 방법 1: Windows 설치형 배포판 (권장 - 고객사 배포용)
1. `release/Client_Release/CyberPortScanner_Setup.exe`를 실행하여 설치 마법사를 진행합니다. (Python 별도 설치 불필요, 실행 파일 및 필수 DLL 모듈만 설치되며 `.py` 소스 코드는 포함되지 않습니다.)
2. 본사에서 발급받은 `license.lic` 파일을 설치 과정에서 선택하거나, 설치 완료 후 설치 폴더(`CyberPortScanner.exe`와 같은 위치)에 복사/붙여넣기합니다.
3. 바탕화면 또는 시작 메뉴의 **CyberPort Scanner Enterprise** 아이콘으로 실행합니다. (제어판 `앱 및 기능`에서 깔끔하게 제거 가능)

### 방법 2: `run.bat` 더블 클릭 (개발/소스코드 실행)
프로젝트 폴더 내의 **`run.bat`** 파일을 더블 클릭하면 바로 실행됩니다.

---

## 🔐 라이선스 관리 (본사 관리자 전용)

- 본사 관리자 전용 도구: `release/HQ_Admin_Only/LicenseManager.exe` (또는 개발 환경에서 `python license_admin.py`)
- 서명용 개인키: `admin_keys/private_key.pem` (**`.gitignore`에 의해 GitHub에 업로드되지 않음 · 절대 외부/고객사 유출 금지**)
- **지원 기능**:
  - **고객사 기간제 (`CLIENT`)**: 만료일 지정 발급 및 연장용 `license.lic` 생성 (PC 시간 과거 조작/롤백 다중 방지 적용)
  - **본사 내부용 무제한 (`INTERNAL`)**: 컨설턴트 내부 점검용 무제한 라이선스 발급
  - **해지용 (`REVOKED`)**: 사용 중지 처리용 파일 발급
  - **검증 및 발급 이력 조회**: 기존 `.lic` 파일 서명 검증 및 본사 발급 이력 관리

### 🔑 최초 셋업 / 신규 환경에서 서명용 키 쌍(`private_key.pem`, `public_key.pem`) 발급 방법

보안상 `admin_keys/` 폴더는 GitHub에 포함되지 않습니다. 저장소를 새로 클론한 환경에서 관리자 기능을 사용하려면 아래 3단계를 진행하세요.

1. **필수 패키지 설치**
   ```bash
   pip install -r requirements.txt
   ```

2. **Ed25519 키 쌍 생성 (`admin_keys/private_key.pem`, `admin_keys/public_key.pem`)**
   ```bash
   python -c "import os; from cryptography.hazmat.primitives.asymmetric import ed25519; from cryptography.hazmat.primitives import serialization; os.makedirs('admin_keys', exist_ok=True); k=ed25519.Ed25519PrivateKey.generate(); open('admin_keys/private_key.pem','wb').write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())); pub=k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo); open('admin_keys/public_key.pem','wb').write(pub); print(pub.decode())"
   ```

3. **공개키 반영 및 재빌드**
   - 터미널에 출력된 `-----BEGIN PUBLIC KEY----- ... -----END PUBLIC KEY-----` 내용을 복사하여 `license_manager.py` 상단의 `PUBLIC_KEY_PEM` 값에 덮어씁니다.
   - `build_release.bat`을 실행하여 새 공개키가 내장된 `CyberPortScanner_Setup.exe`와 `LicenseManager.exe`를 빌드합니다.
   - 기존에 배포한 고객사 프로그램과 호환을 유지해야 한다면 새 키를 생성하지 말고 **사내 안전 저장소에 백업해 둔 기존 `private_key.pem`을 `admin_keys/private_key.pem`에 복사**해 사용하세요.

---

## 🔨 전체 배포판 재빌드 방법

코드 수정 후 설치 파일(`CyberPortScanner_Setup.exe`) 및 관리자 도구(`LicenseManager.exe`)를 한 번에 재빌드하려면:
- `build_release.bat` 더블 클릭

빌드가 완료되면 `release\Client_Release\`(고객사 전달용)와 `release\HQ_Admin_Only\`(본사 보관용) 폴더가 자동으로 분리 생성됩니다.
