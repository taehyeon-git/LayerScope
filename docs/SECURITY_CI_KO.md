# LayerScope DevSecOps 보안 CI 기술 가이드

LayerScope는 FastAPI·Scapy로 PCAP의 패킷과 TCP/IP 계층을 시각화한다. 서비스와 UI의 기존 동작을 유지하면서 기능 검사, SAST, SCA, SBOM을 코드 변경마다 반복한다. 이 문서는 실행 조건과 실패 정책을 읽는 방법, SBOM 생성·검증, 실제 탐지와 수정의 증거를 설명한다.

## 1. CI/CD의 기본 원리와 자동 실행 이유

CI는 변경한 코드를 합치기 전에 정해진 검사를 자동 반복하는 과정이다. GitHub는 저장소의 `.github/workflows/security-ci.yml`을 읽고 `on`에 해당하는 이벤트가 발생하면 Job을 실행한다. pytest·Bandit·pip-audit가 자동으로 켜지는 것이 아니라, YAML의 `run`에 그 명령을 등록했기 때문에 실행된다.

```yaml
on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
  workflow_dispatch:
```

- `push.branches`는 코드를 Push한 브랜치다. PR 병합으로 `main`이 변경될 때도 해당한다.
- `pull_request.branches`는 PR의 목적지다. `main` 대상 PR을 새로 열거나 코드를 갱신하면 검사한다.
- `workflow_dispatch`는 수동 실행을 허용한다.

각 Job은 Ubuntu 실행 환경을 따로 준비한다. `checkout`으로 코드를 가져오고, Python 3.14와 고정 의존성을 설치한 뒤 실제 명령을 실행한다. `needs`로 선후 관계를 지정하지 않았으므로 Job들은 서로의 성공을 기다리지 않는다. 같은 Job의 Step은 순서대로 진행한다.

기존 Functional Tests·SAST·SCA를 유지하고 SBOM을 추가한 네 Job 구성이다. 먼저 추가했던 브라우저 E2E는 Functional Tests 안의 별도 단계로 옮겨 검사 범위를 유지한다.

```mermaid
flowchart LR
    A[Developer] --> B[main 대상 PR / main Push]
    B --> C[GitHub Actions]
    C --> D[Functional Tests: 단위·API·파서 + Browser E2E]
    C --> E[SAST: Bandit]
    C --> F[SCA: pip-audit]
    C --> G[SBOM: CycloneDX + 검증기]
    D --> H[상태 · 로그 · Artifact]
    E --> H
    F --> H
    G --> H
    H --> I[분석 → 수정 → 같은 검사 재실행]
```

CD는 검증한 변경을 배포 가능한 상태로 준비하거나 실제 배포하는 과정이다. 이 프로젝트는 CI를 구현하며 배포를 자동 수행하지 않는다. 워크플로가 있다는 사실만으로 PR 병합이 강제 차단되지는 않는다. 별도의 브랜치 보호 또는 ruleset 설정이 필요하다.

## 2. 검사별 목적·범위·실패 처리

| Job | 실행하는 검사 | 범위 | 실패 기준 |
| --- | --- | --- | --- |
| Functional Tests | pytest와 실제 Chrome E2E | API·파서·SBOM 검증기 단위 테스트, 업로드·렌더링·패킷 선택·오류 UI | 테스트 실패·실행 오류·브라우저 시작 실패 |
| SAST | Bandit | 앱과 SBOM 검증 Python 코드; 테스트·가상환경·생성물 제외 | LOW 이상을 포함한 모든 finding 또는 분석 처리 오류 |
| SCA | pip-audit | 실행 requirements의 직접·전이 의존성, 설치한 개발·E2E·SBOM 도구 전체 | 알려진 취약점, 의존성 수집·감사 오류 |
| SBOM | CycloneDX JSON 생성과 검증 | `requirements.txt`의 런타임 구성요소와 정확한 버전 | 생성·스키마 실패, 구성요소 누락·추가·중복·버전/purl 불일치, 전이 의존성 누락 |

**SAST**는 우리가 작성한 코드의 위험한 사용법을 찾는다. **SCA**는 외부 패키지의 버전을 공개 취약점 정보와 비교한다. **SBOM**은 어떤 패키지와 버전을 사용했는지 표준 목록으로 기록한다. SBOM은 취약점 검사나 안전성 인증서가 아니다.

실패 처리는 다음처럼 읽는다.

1. `run`의 검사 명령이 0이 아닌 종료 코드를 반환하면 Step과 Job이 실패한다. 명시한 Bash는 실패한 명령 뒤의 일반 명령 실행을 중단한다.
2. Bandit이 finding 없이 종료 0을 반환하더라도 JSON의 `errors`가 비어 있지 않으면 추가 검증이 실패시킨다. 실제 구문 오류 fixture로 이 동작을 확인했다.
3. pip-audit는 취약점 ID를 무시하지 않고 `--strict`로 수집 실패도 실패시킨다. 런타임 감사가 실패하더라도 설치 단계가 성공했고 취소되지 않았다면 설치 환경 감사 결과도 수집한다. 앞선 실패는 남는다.
4. 보고서의 `if: always()`는 앞 검사 실패 후에도 출력·업로드를 시도하게 한다. 실패 상태를 성공으로 바꾸지 않는다. 서버 종료나 시간 초과까지 업로드를 보장하는 설정은 아니다.
5. `hashFiles(...) != ''`는 보고서가 있을 때만 출력하기 위한 조건이다. `if-no-files-found: warn`은 보고서가 없을 때 업로드 단계의 동작만 정한다.

Functional Tests에서는 Python 의존성 설치가 성공했고 취소되지 않았다면, API·단위 테스트가 실패해도 브라우저 준비와 E2E 결과 수집을 시도한다. 반대로 브라우저 준비가 실패하면 E2E 단계는 실행할 수 없고 Job은 실패 상태로 남는다. SBOM Artifact는 `if-no-files-found: error`를 사용해 업로드할 파일이 전혀 없으면 실패한다. 각 필수 파일의 생성·읽기·검증 실패는 그 앞의 명령에서도 실패로 처리한다.

`contents: read`, `persist-credentials: false`, 공식 Action의 전체 SHA 고정과 Job 시간 제한을 적용했다. Secrets, `pull_request_target`, `continue-on-error`, Bandit `--exit-zero`, 취약점 ID 예외로 실패를 감추지 않는다.

## 3. 구현 파일과 의존성의 경계

| 파일 | 역할 |
| --- | --- |
| `main.py`, `packet_parser.py`, `templates/`, `static/` | 기존 앱과 UI; 이번 CI·SBOM 작업을 위한 불필요한 기능 변경 없음 |
| `tests/test_api.py`, `tests/test_packet_parser.py` | API 경계와 프로토콜 필드·HTTP 식별·100개 제한 |
| `tests/e2e/` | 별도 Uvicorn과 실제 headless 브라우저의 사용자 흐름 |
| `tests/test_sbom.py` | 누락·중복·버전 불일치 등 SBOM 검증기의 실패 조건 |
| `scripts/validate_sbom.py` | requirements·SBOM·설치 메타데이터 대조 |
| `scripts/validate_sbom_schema.py` | 공식 CycloneDX 라이브러리의 strict JSON 스키마 검증 |
| `requirements.txt` | 직접 4개와 전이 12개를 포함한 런타임 16개 버전 고정 |
| `requirements-dev.txt` | 기본 테스트·보안 도구와 그 전이 의존성 |
| `requirements-e2e.txt` | 개발 의존성을 포함하고 Playwright·greenlet 추가 |
| `requirements-sbom.txt` | E2E 의존성을 포함하고 CycloneDX 생성·검증 도구 추가 |
| `.bandit` | 테스트·가상환경·Git·캐시·생성 보고서 제외; 규칙 제외 없음 |
| `.github/workflows/security-ci.yml` | 이벤트, 네 Job, 실패 정책, 보고서 보관 |
| `docs/evidence/` | 실제 실행 결과와 수정 전후의 역사적 기록 |

원본 requirements에는 버전이 없었다. 원본 개발자의 설치 버전은 알 수 없으므로, 임의의 옛 앱 패키지를 업데이트했다고 주장하지 않는다. 새 격리 환경에서 해결·설치·테스트한 버전을 직접·전이 의존성까지 고정했다. 이후 개발 도구 감사에서 실제 발견한 pip 취약점은 별도로 수정했다.

SBOM 생성 도구는 `cyclonedx-bom` 9.0.2이며 Python 모듈 이름은 `cyclonedx_py`다. 기존 `cyclonedx-python-lib` 11.14.0과 함께 사용한다. 생성 도구가 설치돼 있다는 이유로 그 도구들을 앱의 런타임 SBOM에 섞지 않는다. 개발·생성 도구는 SCA의 전체 환경 감사에서 별도로 확인한다.

## 4. 로컬 설치·테스트·SBOM 실행

저장소 루트에서 Python 3.14 가상환경을 사용한다. 설치·공개 취약점 조회·브라우저 준비에는 인터넷이 필요하다. 기능 테스트는 합성 Scapy 패킷과 임시 파일을 사용하며 실제 스니핑·패킷 전송·관리자 권한·외부 서버 접속이 필요하지 않다.

### Windows PowerShell

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade "pip==26.3.1"
.\.venv\Scripts\python.exe -m pip install -r requirements-sbom.txt
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m bandit -r .
.\.venv\Scripts\python.exe -m pip_audit -r requirements.txt --strict --progress-spinner off --aliases on
.\.venv\Scripts\python.exe -m pip_audit --strict --progress-spinner off --aliases on
.\.venv\Scripts\python.exe -m playwright install --only-shell chromium
.\.venv\Scripts\python.exe -m pytest tests/e2e -m e2e -q --junitxml=reports/e2e.xml
```

가상환경 활성화나 PowerShell 실행 정책 변경은 필요하지 않다. 명령 직후 `$LASTEXITCODE`로 네이티브 프로그램의 종료 코드를 확인할 수 있다. 기본 pytest는 `not e2e` 마커로 단위·API·파서를 실행하고, 브라우저 검사는 `-m e2e`로 명시 선택한다.

### Linux와 Ubuntu CI

```bash
python3.14 -m venv .venv
.venv/bin/python -m pip install --upgrade "pip==26.3.1"
.venv/bin/python -m pip install -r requirements-sbom.txt
.venv/bin/python -m pip check
.venv/bin/python -m pytest -q
.venv/bin/python -m bandit -r .
.venv/bin/python -m pip_audit -r requirements.txt --strict --progress-spinner off --aliases on
.venv/bin/python -m pip_audit --strict --progress-spinner off --aliases on
```

기설치 Google Chrome이 있는 Ubuntu에서는 다음과 같이 준비한다.

```bash
sudo apt-get update
sudo apt-get install -y libatomic1
.venv/bin/python -m playwright install-deps chromium
google-chrome --version
export LAYERSCOPE_E2E_BROWSER_CHANNEL=chrome
.venv/bin/python -m pytest tests/e2e -m e2e -q --junitxml=reports/e2e.xml
```

Windows 기본값은 Playwright가 내려받은 Chromium headless shell이고, Ubuntu CI는 runner의 기존 Chrome 채널을 사용한다. 두 경우 모두 sandbox를 요청하고 임시 브라우저 컨텍스트를 사용한다. 사용자의 로그인 프로필을 열지 않는다. 실제 채널·버전·설정은 `reports/e2e/browser-info.json`에 남긴다.

### CycloneDX JSON 생성과 검증

같은 가상환경의 `python`을 사용하고 먼저 `reports` 폴더를 만든다.

```bash
python -m cyclonedx_py requirements requirements.txt --output-format JSON --spec-version 1.6 --output-reproducible --validate --output-file reports/sbom.cdx.json
python scripts/validate_sbom_schema.py reports/sbom.cdx.json --summary reports/sbom-schema-validation.json
python scripts/validate_sbom.py --requirements requirements.txt --sbom reports/sbom.cdx.json --summary reports/sbom-validation.json --check-installed
```

첫 명령은 공식 CycloneDX 도구로 JSON을 생성하고 검증한다. 두 번째는 공식 라이브러리의 strict JSON 스키마 검증 결과를 별도 보고서로 남긴다. 세 번째는 이 프로젝트의 정확성 검사다. `--check-installed`는 설치 메타데이터와 버전을 대조하고, 활성 전이 의존성이 고정 목록에 빠지거나 제약과 충돌하면 실패시킨다.

`--output-reproducible`은 시간·무작위 값 때문에 출력이 달라지는 요소를 줄인다. CI는 동일한 입력과 도구 환경에서 다시 생성한 결과를 비교한다. 이것을 모든 OS·도구 버전에서 동일한 바이트가 나온다는 보장으로 해석하지 않는다. [CycloneDX 공식 사용법](https://cyclonedx-bom-tool.readthedocs.io/en/latest/usage.html)

## 5. SBOM 범위·검증·Artifact 확인

현재 입력 파일에는 FastAPI `0.168.4`, Scapy `2.8.0`, Uvicorn `0.58.0`, python-multipart `0.0.37`와 전이 패키지 12개가 모두 `==`로 고정돼 있다. 따라서 requirements 모드의 결과에서도 16개 런타임 구성요소의 이름·버전이 일치해야 한다.

검증을 세 층으로 구분한다.

| 층 | 확인하는 내용 | 잡아내는 문제 |
| --- | --- | --- |
| CycloneDX 스키마 | JSON이 CycloneDX 1.6 형식을 만족하는지 | 문서 형식·타입·필수 구조 오류 |
| 구성요소 대조 | 활성 requirements와 component 이름·버전·purl·고유 참조 일치 | 빠짐·불필요한 개발 도구 유입·중복·잘못된 버전 |
| 설치 메타데이터 대조 | 설치 버전과 활성 전이 의존성 제약까지 일치 | SBOM과 입력 파일이 함께 같은 패키지를 빠뜨린 경우 |

**requirements 모드는 전이 의존성을 자동 해결하거나 완전한 dependency edge를 만들지 않는다.** 이 프로젝트는 입력에 전이 패키지를 고정하고 설치 메타데이터로 누락을 보완한다. SBOM의 빈 의존성 그래프를 완전한 런타임 그래프로 소개하지 않는다. [CycloneDX 생성 방식](https://cyclonedx-bom-tool.readthedocs.io/en/latest/usage.html)

PR의 Checks에서 **Functional Tests / SAST / SCA / SBOM**을 확인한다. 실행 페이지의 Artifact에서 다음 파일을 내려받아 원본을 읽는다.

- `functional-tests-report`: 단위·API·파서 결과 XML
- `browser-e2e-report`: E2E XML, 실제 화면 PNG, 브라우저 정보, 실패 시 trace
- `sast-report`: Bandit JSON
- `sca-report`: 런타임·전체 설치 환경 감사 JSON
- `runtime-sbom`: `sbom.cdx.json`, `sbom-validation.json`, `sbom-schema-validation.json`, 입력 스냅샷 `sbom-requirements.txt`

Artifact 이름과 Job 수는 다르다. Functional Tests 한 Job이 기능·브라우저 보고서 두 개를 보관하므로 네 Job에서 다섯 artifact 묶음을 만들 수 있다. 보고서는 7일 보관하고, 이후에도 필요한 검증 기록은 소스의 evidence 또는 별도 보관본으로 남긴다.

## 6. 실제 실행 결과와 역사적 기록

### SBOM 추가 PR의 실제 GitHub Actions 검증

[PR #3](https://github.com/taehyeon-git/LayerScope/pull/3)의 [실행 52665481081](https://github.com/taehyeon-git/LayerScope/actions/runs/52665481081)은 **2026-12-30 02:46 UTC / Ubuntu 26.04 / Python 3.14.11**에서 **Functional Tests·SAST·SCA·SBOM 네 Job 모두 성공**했다. 검증 소스는 [`dff895c66bfd87e10fbe07607551434e6523c2e7`](https://github.com/taehyeon-git/LayerScope/commit/dff895c66bfd87e10fbe07607551434e6523c2e7)이다. [GitHub API 상태 기록](evidence/sbom-github/github-api.json)과 [다운로드·재검증 집계](evidence/sbom-github/verification.json)를 함께 보관한다. 이 결과는 해당 구현 커밋의 검사이며, 이후 문서·증거 추가 커밋의 상태는 그 커밋의 실행에서 확인한다.

| Job·검사 | 실제 결과 | 다운로드한 증거 |
| --- | --- | --- |
| Functional Tests · 기본 pytest | **48개 통과**, 실패·오류·skip 0 | [JUnit](evidence/sbom-github/functional-tests-report/pytest.xml) |
| Functional Tests · Chrome E2E | **7개 통과**, 실패·오류·skip 0; sandbox 활성 | [JUnit](evidence/sbom-github/browser-e2e-report/e2e.xml) |
| SAST | **4파일·378 LOC**, findings/errors 0 | [Bandit JSON](evidence/sbom-github/sast-report/bandit.json) |
| SCA · 런타임 | **16개**, 알려진 취약점·skip 0 | [감사 JSON](evidence/sbom-github/sca-report/pip-audit.json) |
| SCA · 전체 환경 | **74개**, 알려진 취약점·skip 0 | [감사 JSON](evidence/sbom-github/sca-report/pip-audit-dev.json) |
| SBOM · strict schema | CycloneDX 1.6 JSON 유효 | [스키마 검증](evidence/sbom-github/runtime-sbom/sbom-schema-validation.json) |
| SBOM · 목록·전이 검증 | 고정 16개 = component 16개, 설치 패키지 16개·활성 제약 19개 확인 | [목록 검증](evidence/sbom-github/runtime-sbom/sbom-validation.json) |
| SBOM · 재생성 | 같은 Ubuntu 환경에서 두 번째 생성과 바이트 비교 성공 | [Job·Step 상태](evidence/sbom-github/github-api.json) |

전체 환경 감사에는 `cyclonedx-bom==9.0.2`, `cyclonedx-python-lib==11.14.0`, `pip==26.3.1`이 실제 포함됐다. 다섯 Artifact 묶음이 저장됐고, `runtime-sbom` 안의 [SBOM JSON](evidence/sbom-github/runtime-sbom/sbom.cdx.json), [입력 스냅샷](evidence/sbom-github/runtime-sbom/sbom-requirements.txt), 위의 검증 JSON 두 개를 모두 내려받아 확인했다. 다운로드한 SBOM의 로컬 재검증도 성공했다.

Windows 로컬의 전체 환경 **75개**와 Ubuntu의 **74개** 차이는 Windows 전용 `colorama` 때문이다. 두 SBOM의 JSON 내용은 같았지만 줄바꿈 차이로 바이트와 SHA256은 달랐다. 재생성 비교가 입증한 범위는 각각의 동일 입력·도구·실행 환경이다.

### SBOM 추가 전 main 기록

SBOM 추가 전 `main` 커밋 `5ce88294ad94f38f1fe55a997b456e7fcafc9cbe`의 [Push 실행](https://github.com/taehyeon-git/LayerScope/actions/runs/51408901031)은 당시 Functional Tests·Browser E2E·SAST·SCA 네 Job이 모두 성공했다. 실제 결과는 기능 **30개**, 브라우저 **7개** 통과, Bandit **2파일·119 LOC·finding/error 0**, 런타임 **16개**, 설치 환경 **53개·취약점/skip 0**이었다. Chrome **159.0.8154.58**과 sandbox 설정도 artifact에서 확인했다.

### SBOM 보완의 실제 로컬 검증

**2026-12-30 UTC / Windows / CPython 3.14.6**에서 CycloneDX `9.0.2`와 라이브러리 `11.14.0`으로 실행한 결과다. 프로젝트 폴더 이름의 날짜가 실행일을 뜻하지는 않는다. [원본 검증 메타데이터](evidence/sbom-local/verification.json).

| 검사 | 실제 결과 | 증거 |
| --- | --- | --- |
| 기본 pytest | API·파서 30개와 SBOM 검증기 18개, 총 **48개 통과** | [JUnit](evidence/sbom-local/pytest.xml) |
| Browser E2E | **7개 통과**, 실패·오류·skip 0 | [JUnit](evidence/sbom-local/e2e.xml) |
| Bandit | 앱과 검증기 **4파일·378 LOC**, finding/error 0 | [JSON](evidence/sbom-local/bandit.json) |
| 설치 환경 전체 SCA | 도구 포함 **75개**, 알려진 취약점·skip 0 | [JSON](evidence/sbom-local/pip-audit-sbom-tools.json) |
| strict schema | CycloneDX 1.6 JSON 유효 | [검증 결과](evidence/sbom-local/sbom-schema-validation.json) |
| 목록·설치 메타데이터 | requirements 16개 = component 16개, 설치 패키지 16개·활성 제약 19개 확인 | [검증 결과](evidence/sbom-local/sbom-validation.json) |
| 재생성 | 같은 입력·도구 환경에서 바이트 동일 | [생성 JSON과 SHA256 기록](evidence/sbom-local/verification.json) |

생성한 [정상 SBOM](evidence/sbom-local/sbom.cdx.json)의 SHA256은 `07d13eb804e525089470fdf7e2ec390d3ef045b2d6bcf900501574fa784699e4`다. FastAPI `0.168.4`, Scapy `2.8.0` 등 이름·버전·purl을 실제 구성요소에서 대조했다. 재생성의 일치는 해당 입력·버전·환경에 대한 검증이며 모든 플랫폼의 바이트 동일성 보장은 아니다. TestClient 폐기 예정 경고 1건은 숨기지 않았다.

정상 통과 외에 다음 네 복사본도 실제 CLI로 검사했다. 원본 SBOM은 바꾸지 않았다.

| 의도적으로 만든 잘못된 입력 | 실제 탐지 | 종료 코드 |
| --- | --- | --- |
| FastAPI 버전을 `0.0.0`으로 변경 | 고정 버전 `0.168.4`와 불일치 | 1 |
| requirements와 SBOM에서 `h11`을 함께 제거 | 설치 메타데이터에서 `uvicorn requires h11` 확인 | 1 |
| 알 수 없는 최상위 필드 추가 | strict schema의 추가 속성 제한 위반 | 1 |
| `metadata.component`에 별도 라이브러리 패키지 숨김 | 스키마는 유효하지만 런타임 목록 범위 위반 | 1 |

[부정 검증 실행 기록](evidence/sbom-local/negative-validation.json)은 네 경우가 예상한 실패 코드로 거부됐음을 보여준다. 특히 `h11` 사례는 입력과 SBOM이 서로 일치하기만 하면 충분하지 않고 활성 전이 의존성도 대조해야 하는 이유를 검증한다. 숨은 metadata 패키지의 [스키마 결과](evidence/sbom-local/hidden-root-schema.json)는 유효하지만 [목록 결과](evidence/sbom-local/hidden-root-validation.json)는 실패하므로, 형식 검사와 내용 정확성 검사를 별도로 유지해야 함을 입증한다. 이 네 부정 검증은 로컬 CLI 실험이며 위 PR 실행의 정상 SBOM 검증과 구분한다.

이전 결과는 삭제하거나 현재 상태로 덮어쓰지 않는다.

| 증거 | 해석 |
| --- | --- |
| [초기 로컬 validation](evidence/validation.json) | 당시 Windows·도구·버전·원격 미실행 상태의 기록 |
| [초기 PR 검증](evidence/github-actions-run-1/verification.json) | 소스 `5115dfa` 대상 원격 실행 |
| [PR #1 병합 후 main](evidence/main-merge/summary.json) | `9cef8fb` 대상 Push 검사 |
| [로컬 E2E](evidence/browser-e2e-local/validation.json) | Playwright·Chromium 7개 시나리오 검증 |
| [브라우저 시작 환경 오류](evidence/browser-ci-environment-failure/summary.json) | 첫 Ubuntu E2E가 실제 실패한 기록 |

초기 Windows 52개, E2E 추가 후 Windows 54개와 Ubuntu 53개는 도구 범위와 Windows 전용 `colorama` 차이에서 비롯된다. TestClient의 폐기 예정 경고는 숨기지 않았고 실패나 취약점으로 오분류하지 않았다.

## 7. B307 탐지 → 분석 → 수정 → 재검증 실험

### B307: 코드의 위험한 사용법 탐지

| 단계 | 실제 수행과 근거 |
| --- | --- |
| 탐지 | 격리 worktree의 `insecure_example.py`에서 `return eval(user_input)`을 Bandit으로 정적 분석해 **B307 / Medium severity / High confidence / 종료 1** 확인 |
| 분석 | 문자열을 Python 표현식으로 평가하는 위험 패턴이다. 웹 앱 입력과 연결하지 않았고 함수를 호출하지 않았으므로 실제 공격 실행은 아님 |
| 수정 | 실습 브랜치에서 위험 fixture 제거. 앱·구현 브랜치에 남기지 않음 |
| 재검사 | 같은 `python -m bandit -r . -f json -o <report>`와 같은 정책에서 **findings 0 / errors 0 / 종료 0** 확인 |
| 입증 | 규칙과 실패 처리가 실제 위험 패턴을 구분했고, fixture 제거 후 동일 검사가 통과했다는 사실 |
| 입증하지 않은 것 | 앱 전체 안전성, 원격 GitHub Actions의 B307 실패→성공 실험, 실제 사용자 입력을 통한 공격 성공 |

위험 fixture 커밋은 `3a01e353b00f0f7148d0e3a3f41eeeef0161aeb9`, 제거 커밋은 `f33869a222a6953c6017b7a3f87e9226d2aefde2`다. [수정 전](evidence/b307-before.json), [수정 후](evidence/b307-after.json), [메타데이터](evidence/b307-experiment.json)를 비교한다. **로컬 실험**을 원격 실패 실험으로 소개하지 않는다.

재현하려면 깨끗한 별도 작업 디렉터리와 실습 브랜치에서 함수만 추가하고 Bandit을 실행한다. 웹 앱에서 import하거나 함수를 호출하지 않는다. 보고서를 저장한 뒤 fixture를 제거하고 같은 검사를 반복한다. 위험 파일을 `main`에 병합하거나 `nosec`·규칙 제외·강제 성공으로 통과시키지 않는다.

### pip: 개발·공급망 의존성의 알려진 취약점 수정

| 단계 | 실제 수행과 근거 |
| --- | --- |
| 탐지 | pip **26.1.2**에서 `PYSEC-2026-3721` 발견. 별칭은 `CVE-2026-13346`, `GHSA-qwm4-qh6w-59xr` |
| 분석 | 악성 인덱스의 이중 인코딩 URL 처리와 관련된 경로 문제다. 앱 API 결함이 아니라 패키지를 내려받고 설치하는 개발 도구의 문제 |
| 수정 | 공식 수정 기준 **26.2.0 이상**을 확인한 뒤 pip **26.3.1**로 업데이트하고 고정 |
| 재검사 | pip 26.3.1이 실제 감사 목록에 포함된 전체 환경에서 알려진 취약점 0. `pip check`, pytest, SAST, 런타임 감사도 다시 통과 |
| 입증 | 감사한 버전이 공개 취약점의 영향 범위를 벗어나며 기존 기능 검사와 함께 사용 가능하다는 사실 |
| 입증하지 않은 것 | 모든 인덱스·패키지의 신뢰성, 미공개 취약점 부재, 운영체제·Chrome 바이너리의 안전성 |

[수정 전 JSON](evidence/pip-audit-dev-before.json)에는 동일한 `PYSEC-2026-3721`이 두 항목으로 기록됐다. **고유 취약점은 한 건**이며 서로 다른 CVE 두 개가 아니다. [공식 Advisory](https://github.com/advisories/GHSA-qwm4-qh6w-59xr)는 영향 버전 `<26.2.0`, 수정 버전 `26.2.0`을 명시한다. [수정 후 JSON](evidence/pip-audit-dev.json)에서 pip 26.3.1 포함과 전체 0건을 확인한다.

추가 범위 검증에서 requirements 해석 보고서가 pip·packaging을 빠뜨리는 것을 확인했다. [중간 보고서](evidence/pip-audit-dev-resolver-after.json)를 보존하고 설치 환경 전체를 감사하도록 바꿨다. 성공 종료 코드뿐 아니라 **어떤 패키지를 실제 감사했는지**도 대조한 사례다.

### 환경 오류와 검사 설정 오류의 구분

Ubuntu E2E의 `No usable sandbox!`는 브라우저 시작 전 오류였다. sandbox와 호스트 보안 정책을 유지한 채 공식 Chrome 채널로 구성하고 후속 main에서 E2E 7개 통과를 확인했다. 이는 취약점 수정이나 테스트 기대 값 변경과 구분한다.

초기 Windows Bandit이 테스트 `assert` 51개를 분석한 것은 제외 경로 설정 문제였다. 경로 glob을 수정하고 앱 소스가 분석 대상에 남아 있는지 확인했다. 또한 Bandit이 구문 분석 오류에도 종료 0을 반환하는 경우를 재현해 JSON `errors` 검사로 실패시켰다. [범위 오류](evidence/bandit-initial-exclusion.json), [처리 오류](evidence/bandit-processing-error.json), [추가 실패 검증](evidence/bandit-processing-error-guard.log).

## 8. 보안 자동화의 한계

- 공개 패턴·취약점 데이터·작성한 테스트 범위 밖의 결함은 남을 수 있다. 검사 성공은 전체 안전성 증명이 아니다.
- 런타임 SBOM은 개발·CI 도구, Python 설치본, OS·Chrome 전체 구성요소를 담지 않는다. JSON 스키마 통과만으로 구성요소의 진실성이나 완전성이 증명되지는 않는다.
- requirements 모드는 완전한 의존성 그래프·라이선스·배포 파일 해시를 자동 확보하지 않는다. 전이 누락 검사는 해당 Python·플랫폼에서 활성화된 설치 메타데이터를 기준으로 한다.
- 버전 고정은 해시 기반 설치나 OS별 완전한 lock을 대신하지 않는다. runner·Chrome·Python 패치 버전과 취약점 데이터는 달라질 수 있다.
- 업로드 5 MiB 읽기 제한은 multipart 수신 전체의 자원 제한이 아니며 100개 반환 제한도 CPU 상한이 아니다. 파싱 예외의 넓은 처리는 내부 결함까지 400으로 보이게 할 수 있다.
- HTTP 인식은 단일 TCP 패킷의 평문 첫 줄이다. TCP 재조립·TLS 복호화·IPv6 분석을 구현하지 않았다.
- 브라우저 검증은 지정한 headless 흐름이다. 네이티브 파일 대화상자, 다른 엔진·모든 화면 크기는 검증하지 않았다. 초기 SkyDive 제어 중단은 과거 별도 세션의 기록으로 유지한다.
- 배포·브랜치 보호와 원격 B307 실패 실험을 수행하지 않았다. Python SCA가 OS·브라우저 바이너리 취약점 검사까지 대신하지 않는다.

## 9. 향후 연구 과제

| 과제 | 다음에 확인할 내용 |
| --- | --- |
| SBOM 변화 추적 | PR 전후 구성요소·버전 차이와 승인 정책 |
| 공급망 출처 | 배포 파일 해시, 서명·출처 검증, Actions SHA 업데이트 검토 |
| DAST·자원 격리 | 실행 중 업로드 API와 요청 제한, 컨테이너 CPU·메모리 제한 |
| 플랫폼 범위 | 다른 Python·OS·브라우저 조합, runner·OS·이미지 취약점 검사 |
| 배포 정책 | 검증한 artifact만 별도 승인 후 배포 |
