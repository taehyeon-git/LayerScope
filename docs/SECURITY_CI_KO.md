# LayerScope DevSecOps 보안 CI 기술 가이드

LayerScope의 기존 PCAP 분석 기능과 UI를 유지하면서, 코드 변경마다 기능과 보안을 함께 확인하는 파이프라인을 구성했다. 작업 기준은 원본 커밋 `79aaa3780a030b0f9d47c2b469a392c35c53e6bc`이며 최초 구현 브랜치는 `feat/security-ci`다. 이 구현은 [PR #1](https://github.com/taehyeon-git/LayerScope/pull/1)을 통해 `main`에 병합됐다. `main.py`, `packet_parser.py`, HTML/CSS/JavaScript는 변경하지 않았다.

## 1. CI/CD의 기본 원리

CI(Continuous Integration)는 개발자가 변경한 코드를 합치기 전에 정해진 검사를 반복하는 과정이다. 사람이 실행을 잊지 않도록 Push나 Pull Request 같은 이벤트에 검사를 연결한다. 테스트가 실패하면 변경 내용을 검토하고 수정한 뒤 같은 검사를 다시 실행한다.

CD는 검증한 변경을 배포 가능한 상태로 준비하는 Continuous Delivery 또는 실제 배포까지 자동화하는 Continuous Deployment를 뜻한다. 이 프로젝트는 **CI까지 구현**한다. 배포나 운영 환경 변경은 포함하지 않는다.

```mermaid
flowchart LR
    A[Developer: 코드 변경] --> B[main 대상 Pull Request 또는 main Push]
    B --> C[GitHub Actions]
    C --> D[Functional Tests: pytest]
    C --> E[SAST: Bandit]
    C --> F[SCA: pip-audit]
    C --> I[Browser E2E: Playwright + Chromium]
    D --> G[Job 상태 · 로그 · 보고서]
    E --> G
    F --> G
    I --> G
    G --> H[원인 분석 → 수정 → 재검증]
```

네 Job은 서로 독립적으로 실행한다. 기능 테스트, 브라우저 E2E, SAST, SCA의 결과를 각각 확인할 수 있다. 워크플로가 존재한다고 병합이 자동 차단되지는 않는다. 저장소 관리자가 별도로 브랜치 보호 또는 ruleset에서 필수 검사로 지정해야 한다.

## 2. 기능 테스트, SAST, SCA의 차이

| 구분 | 확인하는 대상 | 이 프로젝트의 도구와 예시 | 주요 한계 |
| --- | --- | --- | --- |
| 기능 테스트 | 실제 실행한 코드의 결과 | pytest: 잘못된 확장자는 HTTP 400, 큰 파일은 413 | 작성한 입력과 검증 조건 밖의 동작은 보장하지 못함 |
| 브라우저 E2E | 실제 웹 서버부터 브라우저 DOM까지의 사용자 흐름 | Playwright + Chromium: 파일 선택, Analyze 클릭, 패킷 선택 | 선택한 브라우저·시나리오 범위만 확인 |
| SAST | 실행 전 소스코드의 위험한 패턴 | Bandit: Python AST에서 위험한 `eval` 사용 탐지 | 문맥을 완전히 이해하지 못해 오탐·미탐 가능 |
| SCA | 사용 중인 외부 패키지와 알려진 취약점 | pip-audit: 패키지명·버전을 취약점 데이터와 비교 | 공개·수집되지 않은 취약점이나 앱 자체 결함은 놓칠 수 있음 |

pytest는 읽기 쉬운 assertion, 독립적인 fixture와 매개변수 테스트를 지원한다. FastAPI의 `TestClient`를 이용하면 별도 웹 서버를 띄우지 않고 API 응답을 검증할 수 있다. [pytest 문서](https://docs.pytest.org/en/stable/), [FastAPI 테스트 문서](https://fastapi.tiangolo.com/tutorial/testing/)

Bandit은 Python 소스를 AST로 분석하므로 이 프로젝트의 두 Python 애플리케이션 파일에 적용하기 쉽다. pip-audit는 requirements 파일을 입력으로 받아 의존성의 알려진 취약점과 수정 버전을 보고하므로 Python SCA에 사용했다. [Bandit CLI 문서](https://bandit.readthedocs.io/en/latest/man/bandit.html), [pip-audit 공식 저장소](https://github.com/pypa/pip-audit)

## 3. 실제 구현 구조

| 파일 | 역할 |
| --- | --- |
| `tests/conftest.py` | TestClient와 합성 패킷 fixture |
| `tests/test_api.py` | 페이지, 정적 자원, 파일 업로드와 예외 처리 검증 |
| `tests/test_packet_parser.py` | 프로토콜 필드, HTTP 식별, 최대 100개 반환 검증 |
| `tests/e2e/` | 실제 Uvicorn 서버와 headless Chromium을 이용한 브라우저 회귀 테스트 |
| `pytest.ini` | 테스트 탐색 디렉터리 지정 |
| `requirements.txt` | 실행 의존성의 직접·전이 버전 고정 |
| `requirements-dev.txt` | 실행 의존성과 테스트·보안 도구의 버전 고정 |
| `requirements-e2e.txt` | 개발 의존성을 포함하고 Playwright 브라우저 테스트 의존성 추가 |
| `.bandit` | 애플리케이션 분석 범위 지정 |
| `.github/workflows/security-ci.yml` | 독립적인 기능 테스트·Browser E2E·SAST·SCA Job |
| `docs/evidence/` | 실제 로컬 검증 결과의 보관본 |

### 독립적인 오프라인 테스트

PCAP은 Scapy 패킷을 메모리의 `BytesIO`에 기록해 생성한다. PCAPNG writer는 pytest가 관리하는 임시 파일을 사용한다. 실제 네트워크 스니핑, 외부 서버, 관리자 권한이 필요하지 않다. `TestClient`는 각 테스트의 context manager 안에서 생성하고 종료한다.

검사 항목은 다음과 같다.

- 메인 페이지와 JavaScript/CSS 응답
- 정상 PCAP·PCAPNG, 대문자 확장자, 응답의 파일명·개수·계층 구조
- 잘못된 확장자, 0바이트 파일, 손상된 파일과 잘린 헤더
- 5 MiB 초과 시 413, 정확히 5 MiB인 입력의 크기 검사 통과
- 파서 예외의 내부 진단 문자열 비노출
- Ethernet/IPv4/TCP/UDP의 실제 헤더 필드
- HTTP 요청 7종과 응답 첫 줄, 비HTTP 및 UDP의 오인식 방지
- 105개 입력에서 순서대로 처음 100개만 반환

크기 경계 테스트는 파서를 대체해 **크기 검사 자체**를 분리한다. 따라서 5 MiB의 임의 바이트가 유효한 PCAP이라는 뜻은 아니다. 손상 파일과 정상 PCAP 파싱은 별도 테스트에서 검증한다.

### 재현 가능한 의존성

원본 `requirements.txt`는 네 가지 패키지를 버전 없이 지정했다. 원본 개발 환경에 실제 설치돼 있던 버전은 확인할 수 없으므로, 특정 구버전의 취약점을 수정했다고 주장하지 않는다.

새 격리 환경에서 의존성을 해결하고 앱 테스트와 감사를 실행한 후, 직접·전이 실행 의존성 16종을 `==`로 고정했다. 테스트·보안 도구와 그 전이 의존성 36종도 별도로 고정했다. `requirements-dev.txt`는 `-r requirements.txt`를 포함하며, Windows 전용 `colorama`에는 환경 marker를 사용한다. 개발 도구의 추가 감사에서 발견한 pip 취약점은 `26.3.1`로 고정해 수정했다. 수정 후 감사 결과는 아래 증거로 별도 확인한다.

직접 실행 의존성은 FastAPI `0.168.4`, Uvicorn `0.58.0`, Scapy `2.8.0`, python-multipart `0.0.37`이다. 검증 도구는 pytest `9.2.0`, Bandit `1.9.4`, pip-audit `2.10.1`이다. 버전이 새롭다는 이유만으로 호환성을 가정하지 않고 실제 테스트 결과를 근거로 사용한다.

브라우저 테스트는 별도의 `requirements-e2e.txt`에서 `requirements-dev.txt`를 포함하고 Playwright `1.66.1`, greenlet `3.5.6`을 고정한다. 일반 기능 테스트 Job과 SAST Job은 기본 개발 의존성을 설치하고, Browser E2E Job 및 설치 환경 전체를 감사하는 SCA Job은 E2E 의존성까지 설치한다. 아래 초기 검증의 Windows 52종·Ubuntu 51종은 E2E 의존성 추가 전 기록이다.

이 파일들은 버전을 고정하지만 배포 파일의 해시를 고정한 lock 파일은 아니다. 후속 GitHub Actions에서 Ubuntu 설치·실행을 검증했으나 운영체제별 완전한 lock을 제공하는 것은 아니다. Python `3.14` 및 `ubuntu-latest`의 패치·이미지는 시간에 따라 달라질 수 있다.

## 4. 로컬 설치와 검사 실행

명령은 저장소 루트에서 실행한다. 아래 예시는 프로젝트 안에 `.venv`를 생성하며 시스템 Python의 패키지를 바꾸지 않는다. 의존성 설치와 SCA 취약점 조회에는 인터넷 연결이 필요하다.

### Windows PowerShell

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade "pip==26.3.1"
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m bandit -r .
.\.venv\Scripts\python.exe -m pip_audit -r requirements.txt --strict --progress-spinner off --aliases on
.\.venv\Scripts\python.exe -m pip_audit --strict --progress-spinner off --aliases on
```

가상환경 활성화나 PowerShell 실행 정책 변경은 필요하지 않다. 각 명령 직후 `$LASTEXITCODE`로 네이티브 프로그램의 종료 코드를 확인할 수 있다.

### Linux/macOS Bash

```bash
python3.14 -m venv .venv
.venv/bin/python -m pip install --upgrade "pip==26.3.1"
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pip check
.venv/bin/python -m pytest -q
.venv/bin/python -m bandit -r .
.venv/bin/python -m pip_audit -r requirements.txt --strict --progress-spinner off --aliases on
.venv/bin/python -m pip_audit --strict --progress-spinner off --aliases on
```

이는 다른 운영체제에서 재현하기 위한 명령이며, 아래 Windows 실행 결과를 Linux/macOS에서 실행한 결과로 해석하면 안 된다.

### 실제 브라우저 E2E 실행

기본 `python -m pytest -q`는 `pytest.ini`의 `not e2e` 선택으로 API·파서 테스트를 실행한다. 브라우저 테스트는 별도 의존성을 설치하고 `e2e` 마커를 명시해 실행한다. 이는 브라우저 도구가 없는 기본 테스트 환경에서도 API·파서 검사를 독립적으로 실행하기 위한 구분이다. CI에서는 별도의 Browser E2E Job이 브라우저 테스트의 실패를 워크플로 실패로 반영한다.

Windows PowerShell:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-e2e.txt
.\.venv\Scripts\python.exe -m playwright install --only-shell chromium
.\.venv\Scripts\python.exe -m pytest tests/e2e -m e2e -q --junitxml=reports/e2e.xml
```

Ubuntu에서 Google Chrome이 이미 설치된 경우:

```bash
.venv/bin/python -m pip install -r requirements-e2e.txt
sudo apt-get update
sudo apt-get install -y libatomic1
.venv/bin/python -m playwright install-deps chromium
google-chrome --version
export LAYERSCOPE_E2E_BROWSER_CHANNEL=chrome
.venv/bin/python -m pytest tests/e2e -m e2e -q --junitxml=reports/e2e.xml
```

Windows의 기본값은 Playwright가 내려받은 Chromium headless shell이다. Ubuntu CI는 runner에 이미 설치된 Google Chrome을 `channel="chrome"`으로 선택한다. 위 Ubuntu 명령도 기설치 Chrome을 전제로 하며 전역 브라우저 설치나 OS 보안 설정 변경 절차를 포함하지 않는다. 두 선택 모두 `chromium_sandbox=True`로 실행하고, `reports/e2e/browser-info.json`에 선택한 채널·실제 버전·sandbox 설정을 남긴다. [Playwright의 Chrome 채널 설명](https://playwright.dev/python/docs/browsers#google-chrome--microsoft-edge)

브라우저 또는 OS 의존성을 최초로 내려받는 단계에는 인터넷과 OS 패키지 설치 권한이 필요하다. 테스트 자체는 합성 캡처와 loopback 앱만 사용하며 실제 네트워크 캡처나 외부 서버를 사용하지 않는다. 사용자의 Chrome 로그인 프로필을 열지 않고 별도의 임시 브라우저 컨텍스트를 사용한다.

SCA Job과 같은 Python 패키지 범위를 감사하려면 `requirements-e2e.txt` 설치 후 `python -m pip_audit --strict --progress-spinner off --aliases on`을 실행한다. pip-audit는 Chromium 실행 파일과 OS 라이브러리까지 감사하는 도구는 아니다.

### 보고서 보관

워크플로는 `reports/pytest.xml`, `reports/e2e.xml`, `reports/bandit.json`, `reports/pip-audit.json`, `reports/pip-audit-dev.json`을 생성한다. 실행 의존성은 `-r requirements.txt`로 해결해 감사하고, 개발·CI 도구와 Python E2E 도구는 고정 의존성을 설치한 격리 환경 전체를 `-r` 없이 감사한다. Browser E2E는 `reports/e2e/`의 스크린샷·실패 trace도 `browser-e2e-report` artifact에 포함한다. 실패 후에도 존재하는 보고서를 출력하고 artifact로 7일간 보관한다. 보고서 출력·업로드 단계의 `always()`는 앞선 검사 실패를 성공으로 바꾸지 않는다.

JSON 보고서에는 SAST 규칙·위치·심각도·신뢰도, SCA 패키지·버전·취약점 ID·별칭·수정 가능 버전이 담긴다. 취약점이 없으면 관련 목록이 비어 있다. 조회 오류로 보고서를 만들지 못한 경우에는 해당 단계의 오류 로그를 확인해야 한다.

## 5. 보안 정책과 GitHub Actions

워크플로 트리거는 `main` Push, `main` 대상 Pull Request, 수동 `workflow_dispatch`다. 네 Job 모두 Python `3.14`와 필요한 고정 의존성을 설치하고 `pip check`를 실행한다.

| 검사 | 실패 기준 | 현재 예외 정책 |
| --- | --- | --- |
| Functional Tests | pytest 실패 또는 실행 오류 | skip/xfail로 실패를 감추지 않음 |
| Browser E2E | 실제 Chromium 테스트 실패 또는 실행 오류 | 테스트를 생략해 성공 처리하지 않음 |
| SAST | 기본 분석의 모든 finding(LOW 이상) 또는 JSON의 처리 오류 | 규칙 skip 및 `nosec` 없음 |
| SCA | 알려진 취약점 또는 감사 실패 | 취약점 ID 무시 없음; `--strict` 적용 |

네트워크·의존성 해결·도구 실행 문제로 검사를 완료하지 못한 경우도 실패로 처리한다. SCA 결과가 없다는 사실만으로 성공으로 판정하지 않는다. 심각도 기준을 조정하거나 예외를 도입한다면 담당자·근거·유효기간·재검토 조건을 기록해야 한다.

Bandit 1.9.4가 구문 오류를 JSON `errors`에 기록하고도 종료 0을 반환하는 경우를 별도 임시 파일로 재현했다. 워크플로는 Bandit 실행 후 JSON의 처리 오류 목록도 확인해 비어 있지 않으면 실패시킨다. 오류 fixture의 추가 검증은 종료 1, 정상 보고서는 종료 0이었다. 앱에 구문 오류를 추가하지 않았다. [오류 JSON](evidence/bandit-processing-error.json), [종료 코드 검증](evidence/bandit-processing-error-guard.log)

`.bandit`의 `exclude`는 테스트, `.venv`, `venv`, Git 메타데이터, pytest 캐시와 생성 보고서를 제외한다. 앞의 `*/`는 재귀 탐색의 `./` 또는 Windows 경로 접두사에도 맞도록 사용한다. 테스트의 `assert`는 검증 문법이므로 앱 SAST 범위에서 테스트를 제외했다. **애플리케이션의 B101 또는 다른 규칙을 전역으로 끄지 않았다.** INI 설정은 `bandit -r .`에서 자동 검색된다. [Bandit 설정 문서](https://bandit.readthedocs.io/en/latest/config.html)

초기 실행에서는 제외 경로가 재귀 탐색 경로와 맞지 않아 테스트의 `assert`에 대해 B101이 51개 보고됐다. 이는 앱 취약점으로 분류하지 않고 **검사 범위 설정 문제**로 분석했다. 경로 패턴을 수정한 후 앱 두 파일이 실제 분석 대상에 남아 있는지와 규칙 skip이 0인지 확인하고 다시 검사했다. [초기 범위 설정 결과](evidence/bandit-initial-exclusion.json)

워크플로에는 `contents: read`, 체크아웃의 `persist-credentials: false`, Job별 20분 제한을 적용했다. 공식 `actions/checkout`, `actions/setup-python`, `actions/upload-artifact`를 전체 커밋 SHA로 고정했다. Secrets, `pull_request_target`, `continue-on-error`, Bandit의 `--exit-zero`는 사용하지 않는다.

사용자 승인 후 `feat/security-ci`를 Push하고 `main` 대상 [PR #1](https://github.com/taehyeon-git/LayerScope/pull/1)을 생성했다. [PR의 Security CI 실행](https://github.com/taehyeon-git/LayerScope/actions/runs/51242281323)에서 세 Job 성공과 보고서 내용을 확인했다. 추가 승인 후 PR을 병합했고, [main Push 실행](https://github.com/taehyeon-git/LayerScope/actions/runs/51243774493)도 모두 통과했다. 저장소의 **Actions → Security CI** 또는 PR의 **Checks**에서 결과를 확인할 수 있다. 배포·브랜치 보호 설정 변경은 수행하지 않았다.

## 6. 실제 로컬 검증 결과와 해석

초기 로컬 검증 환경은 **Windows / CPython 3.14.6**이다. 아래 표는 E2E 의존성 추가 전의 기록이다. 날짜·도구 버전·종료 코드는 [검증 메타데이터](evidence/validation.json), 원본 결과는 아래 보고서를 참고한다. 브라우저 E2E 보완 결과는 별도 항목에 구분했다.

| 검사 | 확인한 결과 | 근거 |
| --- | --- | --- |
| pip check | 의존성 충돌 없음, 종료 코드 0 | [검증 로그](evidence/pip-check.log) |
| pytest | 30 passed, 경고 1건, 종료 코드 0 | [JUnit XML](evidence/pytest.xml) |
| Bandit | 앱 2파일·119 LOC, finding 0, 처리 오류 0 | [Bandit JSON](evidence/bandit.json) |
| pip-audit | 실행 의존성 16종, 조회 시점의 알려진 취약점 0 | [pip-audit JSON](evidence/pip-audit.json) |
| 설치 환경 전체 SCA | 52종, 알려진 취약점 0, skip 0, 종료 코드 0 | [설치 환경 감사 JSON](evidence/pip-audit-dev.json) |
| actionlint 1.7.12 | 워크플로 정적 검증 통과 | [검증 로그](evidence/actionlint.log) |
| 실제 HTTP 요청 | Uvicorn loopback 서버에 6건 요청, 6건 통과 | [HTTP smoke 결과](evidence/http-smoke.json) |

pytest 경고는 Starlette TestClient의 `httpx` 사용이 폐기 예정이며 `httpx2`를 권장한다는 알림이다. 현재 테스트는 통과하며, 이 알림 자체를 취약점이나 실패로 분류하지 않는다. 향후 호환성을 검토해 테스트 클라이언트를 전환하고 다시 검증해야 한다. 경고 필터로 숨기지 않았다.

Bandit 결과 0은 적용한 규칙이 해당 앱 소스에서 위험 패턴을 찾지 못했다는 뜻이다. pip-audit 결과 0은 조회 시점에 검사한 버전과 일치하는 알려진 취약점이 없었다는 뜻이다. 어느 결과도 전체 애플리케이션이 안전하다는 증명은 아니다.

### 개발·CI 도구의 실제 취약점 발견과 수정

실행 의존성 감사에 이어 `requirements-dev.txt`를 감사했을 때, 고정한 **pip 26.1.2**에서 **CVE-2026-13346 / PYSEC-2026-3721 / GHSA-qwm4-qh6w-59xr**를 발견했다. [수정 전 JSON](evidence/pip-audit-dev-before.json)에는 같은 `PYSEC-2026-3721`이 2개 항목으로 중복 기록돼 있다. 서로 다른 취약점 2건이 아니라 **고유 취약점 1건**이며 CVE와 GHSA는 그 별칭이다.

공식 advisory는 pip `<26.2.0`에 영향을 주며 `26.2.0`에서 수정했다고 명시한다. 악성 패키지 인덱스의 이중 인코딩 URL 처리와 관련된 경로 문제로, 패키지를 내려받거나 설치하는 조건에서 영향을 받는다. 앱 API의 결함이나 오탐으로 처리하지 않고 개발·공급망 의존성 문제로 분류했다. [GitHub Advisory](https://github.com/advisories/GHSA-qwm4-qh6w-59xr), [pip 공식 변경 기록](https://pip.pypa.io/en/stable/news/)

수정으로 pip를 `26.3.1`에 고정하고 가상환경에도 설치했다. 수정 후 `pip check`, pytest, Bandit, 실행 의존성 감사와 설치 환경 전체 감사를 다시 실행했으며 모두 종료 코드 **0**을 확인했다. 최종 환경 감사에는 **pip 26.3.1과 packaging 26.4를 포함한 52종**이 실제로 담겼고, 알려진 취약점 **0**, skip **0**이었다. 현재 환경에서 활성화된 고정 버전 52종, 실제 설치 목록 52종, 감사 목록 52종의 패키지명과 버전도 일치했다. [수정 후 JSON](evidence/pip-audit-dev.json), [검증 메타데이터](evidence/validation.json)

수정 후 `-r requirements-dev.txt` 방식의 해결 결과와 실제 설치 목록도 대조했다. 감사 JSON에서 `pip`와 `packaging`이 빠져 있는 것을 확인했으므로, 그 결과만으로 두 패키지의 검사를 완료했다고 판단하지 않았다. 최종 개발 도구 검사는 새 격리 환경의 **실제 설치 목록 전체**를 대상으로 실행하도록 변경했다. 이 때문에 위의 두 번째 감사 명령에는 `-r` 옵션이 없다. 누락을 확인한 중간 결과는 [requirements 해결 방식의 수정 후 JSON](evidence/pip-audit-dev-resolver-after.json)으로 보존했다.

### GitHub Actions의 실제 Ubuntu 검증

소스 커밋 `5115dfa4c45403c6a7d8943f77809f748ec4d2d4`를 대상으로 [PR #1](https://github.com/taehyeon-git/LayerScope/pull/1)의 `pull_request` 이벤트가 실행됐다. 원격 환경은 **Ubuntu 26.04.1 / CPython 3.14.11**이다. [Security CI run](https://github.com/taehyeon-git/LayerScope/actions/runs/51242281323)은 2026-12-23 03:56:42–03:57:27 UTC에 기록됐으며 세 Job 모두 성공했다. 내려받은 artifact도 직접 읽어 다음 결과를 확인했다.

| 원격 검사 | 실제 결과 | 다운로드한 증거 |
| --- | --- | --- |
| Functional Tests | 30 tests, failure/error/skip 0, 경고 1건 | [JUnit XML](evidence/github-actions-run-1/functional-tests-report/pytest.xml) |
| SAST | 앱 2파일·119 LOC, finding/error/규칙 skip 0 | [Bandit JSON](evidence/github-actions-run-1/sast-report/bandit.json) |
| runtime SCA | 패키지 16개, 알려진 취약점 0 | [runtime JSON](evidence/github-actions-run-1/sca-report/pip-audit.json) |
| 설치 환경 SCA | 패키지 51개, 알려진 취약점·skip 0 | [환경 JSON](evidence/github-actions-run-1/sca-report/pip-audit-dev.json) |

환경 감사에 pip `26.3.1`과 packaging `26.4`가 포함된 것을 확인했다. Ubuntu에는 Windows 전용 marker의 `colorama`가 없으므로 Windows 52개와 Ubuntu 51개의 차이는 감사 누락을 뜻하지 않는다. [원격 검증 메타데이터](evidence/github-actions-run-1/verification.json)를 별도로 보관하며, [기존 validation.json](evidence/validation.json)의 원격 미실행 표시는 앞선 로컬 검증 당시의 기록으로 유지한다. 이후 커밋의 성공 여부는 그 커밋을 대상으로 한 새 실행에서 다시 판단해야 한다.

### PR 병합 후 main 검증

PR #1은 2026-12-23 **04:06:17 UTC**에 `main`으로 병합됐다. 머지 커밋은 `9cef8fb08539b3fe6971cece5955dbff6b104617`이며, 이 SHA를 대상으로 한 [main Push 실행](https://github.com/taehyeon-git/LayerScope/actions/runs/51243774493)의 세 Job이 모두 성공했다. 내려받은 보고서에서 pytest **30개 통과**, Bandit **2파일·119 LOC·finding/error 0**, runtime SCA **16개**, 설치 환경 SCA **51개·취약점/skip 0**을 확인했다. [main 검증 기록](evidence/main-merge/summary.json).

이전 증거 파일의 `merged: false`는 PR이 열려 있던 시점의 기록으로 유지한다. 현재 병합 상태와 main 실행 결과는 위 별도 기록을 기준으로 확인한다.

### 실제 Chromium E2E 보완 검증

Playwright **1.66.1**과 Chromium headless shell **161.0.8219.4**를 이용해 실제 브라우저 E2E **7개 통과**, 실패·오류·skip **0**을 확인했다. Starlette TestClient의 폐기 예정 경고 1건은 숨기지 않았다. [E2E JUnit](evidence/browser-e2e-local/e2e.xml), [검증 메타데이터](evidence/browser-e2e-local/validation.json).

| 브라우저 시나리오 | 확인한 동작 |
| --- | --- |
| 초기 화면 | 제목, 업로드 입력, Analyze 버튼, 초기 안내문 표시 |
| PCAP 업로드·선택 | 실제 POST 응답, 2개 패킷 표시, HTTP/TCP 기본 계층, 두 번째 UDP 선택 후 필드 변경 |
| PCAPNG 업로드 | 실제 분석 결과의 개수와 HTTP 첫 줄 표시 |
| 오류 4종 | 빈 파일·손상 파일·잘못된 확장자·5 MiB 초과 파일의 400/413 및 이전 결과 제거 |

합성 파일을 브라우저의 파일 입력에 설정하고 버튼 클릭·DOM 표시까지 확인했다. [HTTP 패킷 화면](evidence/browser-e2e-local/http-packet.png), [UDP 패킷 선택 후 화면](evidence/browser-e2e-local/upload-and-selection.png). 이는 별도 Uvicorn 서버와 headless Chromium을 연결한 E2E 결과이며 네이티브 Windows 파일 선택 대화상자를 자동화한 결과는 아니다.

같은 보완 작업에서 기본 API·파서 테스트 **30개 통과·E2E 7개 deselected**, Bandit **앱 2파일·119 LOC·finding/error 0**, 의존성 충돌 없음, Playwright·greenlet을 포함한 설치 환경 **54종·알려진 취약점/skip 0**을 확인했다. [기능 테스트 JUnit](evidence/browser-e2e-local/pytest.xml), [Bandit](evidence/browser-e2e-local/bandit.json), [확장 환경 SCA](evidence/browser-e2e-local/pip-audit-e2e.json).

초기의 SkyDive 제어 세션은 브라우저 URL 허용 범위를 확인할 수 없어 중단됐다. 그 세션의 성공으로 기록을 바꾸지 않았으며, 위 Playwright E2E를 별도 브라우저 검증 증거로 추가했다. 다른 브라우저 엔진, 네이티브 데스크톱 조작, 모든 화면 크기까지 확인한 것은 아니다.

### Ubuntu CI의 브라우저 시작 오류 분석

[PR #2의 첫 실행](https://github.com/taehyeon-git/LayerScope/actions/runs/51406776972)에서 Functional Tests·SAST·SCA는 성공했지만 Browser E2E는 시작 단계에서 `No usable sandbox!`로 7개 오류를 기록했다. 앱 동작 검증까지 진입하지 못한 **CI 브라우저 실행 환경 문제**로 분류했다. [실패 요약](evidence/browser-ci-environment-failure/summary.json), [시작 로그](evidence/browser-ci-environment-failure/startup.log).

Ubuntu 23.10 이후의 AppArmor 정책은 내려받은 Chromium 개발 바이너리와 `/opt/google/chrome/chrome`에 설치된 Chrome을 다르게 취급할 수 있다. 이에 CI는 runner의 기설치 Chrome 채널을 사용하도록 바꾸고 브라우저 sandbox 설정은 `True`로 유지했다. 검사 생략이나 성공 강제 대신 실행 환경을 수정한 것이다. 수정 후 성공 여부는 새 실행의 결과와 `browser-info.json`으로 확인한다. [Chromium의 AppArmor 설명](https://chromium.googlesource.com/chromium/src/+/main/docs/security/apparmor-userns-restrictions.md)

별도로 Uvicorn을 `127.0.0.1:8765`에 실행한 뒤 실제 HTTP 요청을 보냈다. 메인 페이지 200, 정상 합성 PCAP 200, 잘못된 확장자·0바이트·손상 파일 각각 400, 5 MiB 초과 413을 확인해 **6/6 통과**했다. 이는 로컬 HTTP 서버를 통한 검증이며, 브라우저 렌더링이나 버튼 클릭·파일 선택을 검증한 UI 테스트는 아니다. [HTTP smoke 원본 결과](evidence/http-smoke.json)

### 실패 원인을 분류하는 방법

| 분류 | 확인할 내용 | 다음 조치 |
| --- | --- | --- |
| 코드 결함 | 기대한 응답·파싱 결과와 실제 값 차이 | 원인을 수정하고 관련 회귀 테스트 실행 |
| 취약한 의존성 | 패키지·버전·ID·수정 버전 | 호환 가능한 수정 버전으로 변경 후 전체 재검증 |
| 오탐 | 경고 위치의 실제 데이터 흐름·입력 출처 | 근거를 기록하고 좁은 범위의 예외 검토 |
| 테스트 구현 오류 | fixture와 기대 값이 실제 명세와 일치하는지 | 명세에 맞게 테스트 수정 |
| 환경·CI 오류 | 설치 충돌, 네트워크, 경로, 도구 오류 | 환경을 복구하고 검사를 다시 실행 |

## 7. B307 탐지 → 분석 → 수정 → 재검증 실험

이 실험은 SAST가 위험한 코드를 찾아 실패 상태를 반환하는지 확인한다. 아래 예시를 웹 앱에서 import하거나 API와 연결하지 않고, 함수를 호출하지도 않는다. Bandit으로 소스만 분석한다.

1. 기존 변경을 안전하게 보관하고 `git status --short`가 비어 있는 별도 작업 디렉터리를 준비한다.
2. `git switch -c lab/bandit-b307`으로 격리된 실습 브랜치를 만든다.
3. 저장소 루트의 새 파일 `insecure_example.py`에 다음 함수만 작성한다.

   ```python
   def insecure_example(user_input):
       return eval(user_input)
   ```

4. 가상환경의 Python으로 다음 검사를 실행한다. `reports` 디렉터리는 먼저 생성한다.

   ```bash
   python -m bandit -r . -f json -o reports/b307-before.json
   ```

   예상 결과는 종료 코드 **1**, 규칙 **B307**이다. 보고서에서 파일·행, 심각도와 신뢰도를 확인한다. `eval`은 문자열을 Python 표현식으로 평가하므로 신뢰할 수 없는 입력과 연결할 경우 위험하다.

5. `insecure_example.py`를 제거한다. 아직 추적하지 않은 실험 파일이라면 PowerShell의 `Remove-Item -LiteralPath .\insecure_example.py` 또는 Bash의 `rm -- insecure_example.py`를 사용한다. 실습 브랜치에서 이미 추적한 파일이라면 `git rm -- insecure_example.py`로 제거한다.
6. **같은 분석 범위와 정책**으로 재실행한다.

   ```bash
   python -m bandit -r . -f json -o reports/b307-after.json
   ```

   예상 결과는 종료 코드 **0**, B307 finding 없음이다. 규칙 제외나 성공 강제 옵션을 추가해서 통과시키면 이 실험의 목적을 충족하지 못한다.

7. `git status --short`로 위험 파일이 남아 있지 않은지 확인한 후 구현 브랜치로 돌아간다. 의도적인 위험 코드는 `feat/security-ci`나 최종 `main`에 남기지 않는다.

실제 실험은 별도 worktree의 `lab/bandit-b307` 브랜치에서 완료했다. 위험 함수가 있는 커밋 `3a01e353b00f0f7148d0e3a3f41eeeef0161aeb9`에서는 **B307 탐지·종료 코드 1**, 파일을 제거한 커밋 `f33869a222a6953c6017b7a3f87e9226d2aefde2`에서는 **finding 0·종료 코드 0**을 확인했다. 함수는 실행하지 않았고 앱에서 import하지도 않았다. 최종 실습 브랜치의 HEAD와 구현 브랜치에는 해당 위험 파일이 없다.

실제 증거는 [수정 전](evidence/b307-before.json), [수정 후](evidence/b307-after.json), [실험 메타데이터](evidence/b307-experiment.json)에서 확인한다. JSON과 종료 코드를 함께 확인해야 한다. 후속 GitHub Actions에서는 위험 fixture가 없는 최종 파이프라인의 성공을 확인했다. B307의 로컬 실패→성공 실험을 원격 실험 결과로 해석해서는 안 된다.

## 8. 보안 자동화의 한계

- 업로드의 5 MiB 제한은 앱이 파일을 읽는 시점에 적용된다. multipart 수신 단계 전체의 메모리·디스크·연결 사용량을 제한하지 않으므로 운영 환경의 프록시 요청 제한, 시간 제한과 요청 빈도 제한이 필요하다.
- 최대 100개 반환 및 파일 크기 제한이 파서 CPU 시간을 엄격히 제한하지는 않는다. 신뢰할 수 없는 캡처 파일에 대한 자원 격리도 별도 과제다.
- 파싱 예외를 넓게 처리해 사용자에게 내부 오류를 노출하지 않지만, 내부 결함도 같은 HTTP 400으로 보일 수 있다. 개인정보를 고려한 서버 측 오류 관찰 체계가 필요하다.
- HTTP 인식은 단일 TCP 패킷의 평문 첫 줄에 한정한다. TCP 재조립, TLS 복호화, IPv6 분석을 구현하지 않았다.
- Bandit은 Python 앱 소스만 검사한다. JavaScript, HTML/CSS, 실행 환경과 업무 로직 전체를 검사하지 않는다.
- SCA는 공개 취약점 데이터의 정확성·갱신 시점과 네트워크 가용성에 의존한다. 악성 패키지 탐지나 코드 실행 시 안전성을 보장하지 않는다.
- SCA는 실행 의존성과 고정한 개발·CI 도구를 감사한다. Python 설치본, 운영체제, GitHub runner 이미지와 Actions 자체의 전체 구성요소까지 감사한 것은 아니다.
- 고정한 버전을 유지하더라도 새 취약점이 공개될 수 있다. 자동 업데이트 검토, 정기 감사와 테스트 재실행이 필요하다.
- 초기 Ubuntu CI와 위 Chromium E2E를 확인했지만 다른 Python·OS·runner 이미지·브라우저 엔진의 모든 조합을 검증하지는 않았다. 브랜치 보호 설정은 적용하지 않았다.
- Python E2E 도구의 SCA 범위와 Chromium 실행 파일·OS 라이브러리의 취약점 검사는 별개다.
- CI에서 선택하는 기설치 Chrome 버전은 runner 이미지에 따라 달라진다. Playwright의 Python 버전 고정만으로 Chrome 버전까지 고정되는 것은 아니며, 실제 버전과 sandbox 설정은 각 실행의 `browser-info.json`을 확인한다.

## 9. 향후 연구 과제

| 과제 | 확인하려는 위험과 결과물 |
| --- | --- |
| DAST | 격리된 실행 환경에서 업로드 API·오류 응답·요청 제한의 동적 검증 |
| 컨테이너 보안 | 최소 권한 실행, 이미지 취약점 검사, 자원 제한 |
| SBOM | 직접·전이 구성요소를 표준 형식으로 기록하고 변경 추적 |
| 공급망 보안 | 배포 파일 해시, Actions SHA 업데이트 검토, 출처·서명 검증 |
| 배포 정책 자동화 | 검증한 artifact만 승인 후 배포하고 정책 위반을 차단 |
| 검증 범위 확대 | Python·OS·브라우저 매트릭스, 추가 UI 회귀, JavaScript 보안 검사, runner·도구 구성요소 감사 |

현재 결과를 출발점으로 삼아 변경·탐지·판단·수정·재검증의 증거를 지속적으로 남기는 것이 목표다.
