# LayerScope Secure CI 구현·검증 보고서

검증일: 2026-12-23. 기준 커밋: `79aaa3780a030b0f9d47c2b469a392c35c53e6bc`.
최초 구현 브랜치: `feat/security-ci` — [PR #1](https://github.com/taehyeon-git/LayerScope/pull/1)로 `main` 병합 완료. 실제 실행 증거는 [evidence/](evidence/)에 보관했다.

이 문서는 초기 보안 CI와 브라우저 보완 단계의 이력이다. 아래 당시 결과는 그대로 보존한다. 현재 SBOM 확장을 포함한 네 Job 구성, 실행 방법과 최신 결과는 [README](../README.md)와 [한국어 기술 가이드](SECURITY_CI_KO.md)를 기준으로 확인한다.

## 1. 구현 요약

기존 LayerScope에 pytest 기능 테스트, 실제 Chromium 브라우저 E2E, Bandit 정적 보안 분석, pip-audit 의존성 감사를 통합했다. GitHub Actions가 `main` Push와 `main` 대상 Pull Request에서 네 검사를 독립적으로 실행하도록 구성했다. 수동 실행 트리거도 제공한다.

`main.py`, `packet_parser.py`, `templates/`, `static/`의 원본 기능과 UI 코드는 수정하지 않았다. 새 로컬 복제본에서 작업했으므로 다른 작업 폴더의 미커밋 변경은 건드리지 않았다. 사용자 승인 후 원격 브랜치를 Push하고 [PR #1](https://github.com/taehyeon-git/LayerScope/pull/1)을 생성했으며, 실제 Ubuntu GitHub Actions의 세 Job 성공과 artifact 내용을 확인했다. 추가 승인 후 PR을 `main`에 병합했고 main Push 검사도 모두 통과했다. 배포·브랜치 보호 등 저장소 설정 변경은 수행하지 않았다.

## 2. 변경 파일

| 파일 | 변경과 역할 |
| --- | --- |
| `tests/conftest.py` | 함수 단위 TestClient, 메모리 PCAP 및 임시 PCAPNG fixture |
| `tests/test_api.py` | 메인 페이지·정적 자원·정상 업로드·확장자·빈 파일·크기 경계·파싱 오류 |
| `tests/test_packet_parser.py` | Ethernet/IPv4/TCP/UDP 필드, HTTP 판별, 처음 100개 제한 |
| `tests/e2e/` | 실제 Uvicorn 서버와 headless Chromium을 이용한 브라우저 회귀 테스트 |
| `pytest.ini` | 테스트 디렉터리와 출력 옵션 |
| `requirements.txt` | 직접 실행 의존성 4개와 전이 의존성을 포함한 16개 버전 고정 |
| `requirements-dev.txt` | 실행 의존성 참조 및 개발·검사 도구 36개 버전 고정 |
| `requirements-e2e.txt` | 기본 개발 의존성과 Playwright·greenlet의 고정 버전 |
| `.bandit` | Windows/POSIX에서 테스트·가상환경·생성물 제외, 보안 규칙 제외 없음 |
| `.github/workflows/security-ci.yml` | 독립 Job 4개, 최소 권한, Action SHA 고정, 실패 결과 보존 |
| `.gitignore` | 로컬 pytest 캐시와 생성 보고서 제외 |
| `README.md` | 기존 내용 유지, DevSecOps Security Pipeline 섹션 추가 |
| `docs/SECURITY_CI_KO.md` | 한국어 원리·구현·실행·분석·재현·한계 설명 |
| `docs/IMPLEMENTATION_REPORT_KO.md` | 이 최종 보고서 |
| `docs/evidence/` | 실제 명령 로그, 종료 코드, JSON/XML, 수정 전후 증거 |

## 3. DevSecOps 아키텍처

```mermaid
flowchart LR
    A[Developer] --> B[GitHub PR to main / main Push]
    B --> C[GitHub Actions]
    C --> D[Functional Tests / pytest]
    C --> E[SAST / Bandit]
    C --> F[SCA / pip-audit runtime + dev]
    C --> I[Browser E2E / Playwright + Chromium]
    D --> G[PASS / FAIL · 로그 · Artifact]
    E --> G
    F --> G
    I --> G
    G --> H[분석 → 수정 → 재검증]
```

각 Job은 `ubuntu-latest`에서 Python `3.14`를 준비하고 고정 의존성을 설치한 뒤 `pip check`를 실행한다. `contents: read`, `persist-credentials: false`, 20분 제한을 적용했다. 보고서는 실패 후에도 출력·업로드하며 7일 보관한다. 실패한 검사에 `continue-on-error`나 강제 성공 옵션을 적용하지 않았다.

기본 pytest 선택은 API·파서 테스트를 실행하고, 별도 Browser E2E Job이 `python -m pytest tests/e2e -m e2e -q --junitxml=reports/e2e.xml`을 실행한다. Browser E2E와 SCA Job은 `requirements-e2e.txt`를 설치하므로 Python 브라우저 도구도 설치 환경 감사에 포함된다. Chromium 실행 파일과 OS 라이브러리의 취약점 검사는 별도 범위다.

Browser E2E의 Windows 기본값은 Playwright Chromium headless shell이고, Ubuntu CI는 runner의 기설치 Google Chrome을 `LAYERSCOPE_E2E_BROWSER_CHANNEL=chrome`으로 선택한다. CI는 `libatomic1` 및 `playwright install-deps chromium`으로 실행 의존성을 준비하며, `google-chrome --version`과 fixture의 `reports/e2e/browser-info.json`으로 실제 브라우저를 기록한다. `chromium_sandbox=True`는 두 선택에서 모두 유지한다.

공식 Actions는 검증한 릴리즈의 전체 SHA로 고정했다: [checkout v7.0.1](https://github.com/actions/checkout/releases/tag/v7.0.1), [setup-python v7.1.0](https://github.com/actions/setup-python/releases/tag/v7.1.0), [upload-artifact v7.0.2](https://github.com/actions/upload-artifact/releases/tag/v7.0.2). 프로젝트 Secrets와 `pull_request_target`은 사용하지 않는다.

## 4. 테스트 결과

초기 로컬 실행 환경은 Windows / CPython **3.14.6**이며 격리된 가상환경을 사용했다. 아래 표는 E2E 의존성 추가 전의 기록이며 `python`은 해당 가상환경의 Python을 뜻한다. 정확한 시간·종료 코드·검증 파일 SHA256은 [validation.json](evidence/validation.json)에 기록했다. 이 파일의 원격 미실행 표시는 로컬 검증 당시의 기록으로 유지하며, 후속 원격 실행과 브라우저 E2E 증거는 별도로 보관한다.

| 실제 실행 명령 | 결과 | 증거 |
| --- | --- | --- |
| `python -m pip check` | PASS, 종료 0 | [로그](evidence/pip-check.log) |
| `python -m pytest -q --junitxml=reports/pytest.xml` | PASS: 30 passed, 경고 1건, 종료 0 | [로그](evidence/pytest.log), [JUnit](evidence/pytest.xml) |
| `python -m bandit -r . -f json -o reports/bandit.json` | PASS: finding 0, 오류 0, 종료 0 | [JSON](evidence/bandit.json) |
| `python -m pip_audit -r requirements.txt --strict --progress-spinner off --aliases on -f json -o reports/pip-audit.json` | PASS: 실행 의존성 16개, 알려진 취약점 0 | [JSON](evidence/pip-audit.json) |
| `python -m pip_audit --strict --progress-spinner off --aliases on -f json -o reports/pip-audit-dev.json` | PASS: 설치된 실행·개발 패키지 52개, 누락·취약점 0, 종료 0 | [JSON](evidence/pip-audit-dev.json) |
| `actionlint .github/workflows/security-ci.yml` (v1.7.12) | PASS, 진단 없음, 종료 0 | [로그](evidence/actionlint.log) |
| 실제 Uvicorn 서버에 대한 loopback HTTP 요청 | PASS: 6/6 | [응답 기록](evidence/http-smoke.json), [서버 로그](evidence/http-server.log) |

HTTP 검증에서는 메인 페이지 200, 정상 합성 PCAP의 두 패킷 분석 200, 잘못된 확장자·빈 파일·손상 파일 400, 5 MiB 초과 413을 확인했다. 처음 분리된 실행 세션 간 연결은 timeout이 발생했으며, 서버와 검사기를 같은 실행 환경에서 함께 시작해 위 결과를 확인하고 해당 서버를 종료했다. 외부 서버에는 접속하지 않았다.

자동 테스트는 실제 스니핑·외부 네트워크·관리자 권한 없이 실행된다. 정확히 5 MiB인 크기 경계 테스트에서는 파서를 대체해 크기 검사만 분리했고, 정상·손상 PCAP 검증은 별도 수행했다. Starlette의 `httpx` 폐기 예정 경고 1건은 숨기지 않았으며 테스트 실패나 취약점으로 오분류하지 않았다.

### GitHub Actions 실제 실행

[PR #1](https://github.com/taehyeon-git/LayerScope/pull/1)의 `pull_request` 이벤트로 실행된 [Security CI run](https://github.com/taehyeon-git/LayerScope/actions/runs/51242281323)에서 **Functional Tests / SAST / SCA 모두 성공**했다. 원격 환경은 **Ubuntu 26.04.1 / CPython 3.14.11**이며, 검증한 소스 커밋은 `5115dfa4c45403c6a7d8943f77809f748ec4d2d4`다. 실행은 2026-12-23 **03:56:42–03:57:27 UTC**에 기록됐다.

| 원격 Job | 다운로드한 artifact에서 확인한 결과 | 원본 증거 |
| --- | --- | --- |
| Functional Tests | 30 tests, failures 0, errors 0, skipped 0, 경고 1건; JUnit 시간 0.296초 | [JUnit XML](evidence/github-actions-run-1/functional-tests-report/pytest.xml) |
| SAST | 앱 2파일·119 LOC, findings 0, errors 0, 규칙 skip 0 | [Bandit JSON](evidence/github-actions-run-1/sast-report/bandit.json) |
| SCA: runtime | 직접·전이 패키지 16개, 알려진 취약점 0 | [runtime JSON](evidence/github-actions-run-1/sca-report/pip-audit.json) |
| SCA: installed environment | 51개, 알려진 취약점 0, skip 0; pip 26.3.1·packaging 26.4 포함 | [환경 JSON](evidence/github-actions-run-1/sca-report/pip-audit-dev.json) |

Ubuntu에서는 Windows 전용 marker가 있는 `colorama`를 설치하지 않으므로 Windows 52개와 Ubuntu 51개는 정상적인 환경 차이다. 세 Job의 결과·로그와 artifact를 함께 확인했으며, 단순히 워크플로가 등록된 것만으로 성공했다고 판단하지 않았다. [원격 검증 메타데이터](evidence/github-actions-run-1/verification.json).

### PR #1 병합 및 main Push 검사

PR #1은 2026-12-23 **04:06:17 UTC**에 병합됐다. 머지 커밋 `9cef8fb08539b3fe6971cece5955dbff6b104617`을 대상으로 한 [main Push 실행](https://github.com/taehyeon-git/LayerScope/actions/runs/51243774493)에서 **Functional Tests / SAST / SCA 모두 성공**했다. 내려받은 보고서에서 pytest **30개 통과**, Bandit **119 LOC·finding/error 0**, runtime **16개**, 설치 환경 **51개·알려진 취약점/skip 0**을 확인했다. [main 검증 기록](evidence/main-merge/summary.json).

기존 로컬·PR 증거는 당시 상태를 담은 기록으로 유지한다. 따라서 과거 JSON의 `merged: false`를 현재 병합 상태에 맞춰 덮어쓰지 않았다.

### 실제 브라우저 E2E 보완

Playwright **1.66.1** / Chromium headless shell **161.0.8219.4**에서 `python -m pytest tests/e2e -m e2e -q --junitxml=reports/e2e.xml`을 실제 실행해 **7개 통과**, 실패·오류·skip **0**을 확인했다. 경고 1건은 기존 Starlette TestClient의 폐기 예정 알림이다. [E2E JUnit](evidence/browser-e2e-local/e2e.xml), [검증 기록](evidence/browser-e2e-local/validation.json).

확인한 시나리오는 초기 화면, PCAP 업로드 후 HTTP/TCP 표시와 UDP 패킷 선택, PCAPNG 업로드, 빈 파일·손상 파일·잘못된 확장자·5 MiB 초과 파일의 오류 표시 및 이전 결과 제거다. 브라우저 파일 입력·Analyze 클릭·실제 API 응답·DOM 표시를 함께 확인했다. [HTTP 화면](evidence/browser-e2e-local/http-packet.png), [UDP 선택 화면](evidence/browser-e2e-local/upload-and-selection.png).

기본 API·파서 테스트도 **30개 통과·E2E 7개 deselected**, Bandit **2파일·119 LOC·finding/error 0**, `pip check`와 actionlint **종료 0**, 확장 설치 환경 SCA **54개·알려진 취약점/skip 0**을 확인했다. [기능 테스트 JUnit](evidence/browser-e2e-local/pytest.xml), [Bandit](evidence/browser-e2e-local/bandit.json), [확장 환경 SCA](evidence/browser-e2e-local/pip-audit-e2e.json). 새 Browser E2E Job은 XML과 스크린샷·실패 trace를 artifact로 보관한다.

### 첫 원격 Browser E2E 실행의 환경 오류와 구성 수정

[PR #2의 첫 CI 실행](https://github.com/taehyeon-git/LayerScope/actions/runs/51406776972)에서 기존 Functional Tests·SAST·SCA는 성공했다. Browser E2E는 내려받은 Chromium을 시작하는 단계에서 `No usable sandbox!`로 7개 setup 오류가 발생했다. 실제 앱 시나리오 실행 전의 CI 환경 오류로 분류했으며 실패를 생략하거나 성공 처리하지 않았다. [실패 요약](evidence/browser-ci-environment-failure/summary.json), [시작 로그](evidence/browser-ci-environment-failure/startup.log).

Ubuntu의 AppArmor 정책이 내려받은 바이너리와 기설치 Chrome에 적용하는 차이를 확인하고, CI에서 runner의 기존 Chrome 채널을 선택하도록 수정했다. sandbox 옵션은 `True`로 유지했다. 이 문서의 위 7개 통과 결과는 로컬 Chromium 실행 기록이며, 수정한 Chrome CI의 성공을 대신하지 않는다. 수정 후 원격 결과는 해당 새 실행과 `browser-info.json`을 기준으로 판단한다. [Playwright 채널 설명](https://playwright.dev/python/docs/browsers#google-chrome--microsoft-edge), [Chromium AppArmor 설명](https://chromium.googlesource.com/chromium/src/+/main/docs/security/apparmor-userns-restrictions.md).

## 5. 보안 분석 결과

**SAST:** 애플리케이션 두 파일 **119 LOC**를 검사해 finding 0, 처리 오류 0, 규칙 skip 0을 확인했다. 정책은 LOW를 포함한 모든 finding 실패다. 초기 Windows 실행의 B101 51건은 테스트 `assert`가 제외되지 않은 범위 설정 문제였다. [초기 결과](evidence/bandit-initial-exclusion.json)를 보존하고 경로 glob을 수정했으며, 앱 파일이 검사 대상에 남아 있는지 확인했다.

Bandit 1.9.4는 구문 오류가 있는 파일의 분석에 실패해도 finding이 없으면 종료 0이 될 수 있음을 별도 임시 파일로 재현했다. SAST Job은 Bandit 실행 직후 JSON의 `errors`도 검사해 하나라도 있으면 실패하게 했다. 실제 오류 fixture에서는 Bandit 종료 0 → 추가 검증 종료 1, 정상 보고서에서는 검증 종료 0을 확인했다. [오류 보고서](evidence/bandit-processing-error.json), [검증 로그](evidence/bandit-processing-error-guard.log). 구문 오류 파일은 앱에 추가하지 않았다.

**실행 의존성 SCA:** 직접·전이 패키지 16개에서 조회 시점의 알려진 취약점 0건을 확인했다. 원본은 버전 미지정이어서 원본 개발 환경에 실제 설치됐던 버전의 안전성은 판단할 수 없다. 새 환경에서 해결한 버전을 기능 테스트로 검증한 후 고정했다.

**개발 도구 SCA:** pip **26.1.2**에서 `PYSEC-2026-3721` / `CVE-2026-13346` / `GHSA-qwm4-qh6w-59xr`를 발견했다. 도구는 2건으로 출력했으나 동일 식별자가 중복된 것으로 **고유 취약점 1건**이다. [수정 전 JSON](evidence/pip-audit-dev-before.json), [실패 로그](evidence/pip-audit-dev-before.log).

공식 advisory의 수정 버전은 **26.2.0** 이상이다. pip **26.3.1**로 업데이트하고 고정했다. 악성 패키지 인덱스 URL 처리 조건에서 영향을 주는 개발·공급망 의존성 문제이며 앱 코드 결함이나 오탐으로 처리하지 않았다. [공식 Advisory](https://github.com/advisories/GHSA-qwm4-qh6w-59xr), [pip 변경 기록](https://pip.pypa.io/en/stable/news/).

최종 수정 후 **Windows 로컬 설치 패키지 52개 전체에서 알려진 취약점 0, skip 0, 종료 0**을 확인했다. pip `26.3.1`과 packaging `26.4`도 실제 감사 목록에 포함됐다. 로컬 requirements의 활성 버전 고정 52개, 설치된 배포 패키지 52개, 감사한 52개의 이름·버전이 모두 일치한다. 후속 Ubuntu CI에서도 Windows 전용 패키지를 제외한 51개의 감사가 통과했다. [로컬 개발 의존성 JSON](evidence/pip-audit-dev.json), [로컬 명령 종료 코드와 대상 대조](evidence/validation.json), [원격 환경 감사](evidence/github-actions-run-1/sca-report/pip-audit-dev.json).

범위 검증 중 requirements 기반 수정 후 보고서에는 pip와 packaging이 빠진 50개만 기록된 것을 확인했다. [해당 보고서](evidence/pip-audit-dev-resolver-after.json)를 보존하고, 개발 도구 감사는 **격리 환경에 실제 설치된 전체 패키지**를 검사하도록 변경했다. 실행 의존성의 `-r requirements.txt` 감사는 전이 의존성 해결을 유지한다. CI에도 이 두 감사 방식을 적용했다. 취약점 ID 예외, `--no-deps`, 보안 검사 성공 강제 옵션은 적용하지 않았다.

## 6. 탐지·수정 실험

실제 로컬 Git worktree의 **`lab/bandit-b307`** 브랜치에서 수행했다. 루트의 별도 `insecure_example.py`에 `return eval(user_input)`이 있는 함수만 추가했으며, 함수를 실행하거나 앱에서 import하지 않았다.

| 단계 | 커밋 | 동일 Bandit 검사 결과 |
| --- | --- | --- |
| 위험 fixture 추가 | `3a01e353b00f0f7148d0e3a3f41eeeef0161aeb9` | FAIL: B307, Medium / High confidence, 종료 1 |
| fixture 제거 | `f33869a222a6953c6017b7a3f87e9226d2aefde2` | PASS: finding 0, 종료 0 |

분석 규칙이나 실패 정책을 바꾸지 않고 파일을 제거해 결과가 달라지는 것을 확인했다. 구현 브랜치·원본 `main`·최종 실습 HEAD에는 위험 파일이 없다. [수정 전](evidence/b307-before.json), [수정 후](evidence/b307-after.json), [실험 메타데이터](evidence/b307-experiment.json), [재현 절차](SECURITY_CI_KO.md#7-b307-탐지--분석--수정--재검증-실험).

이는 로컬 실패·성공 실험이다. 후속 GitHub Actions에서는 위험 fixture가 없는 최종 파이프라인의 성공을 확인했으며, B307의 원격 실패→성공 실험까지 수행한 것으로 주장하지 않는다.

## 7. GitHub Actions 확인 방법

사용자 승인 후 생성한 [PR #1](https://github.com/taehyeon-git/LayerScope/pull/1)은 병합됐다. PR 단계의 검사는 `pull_request` 이벤트, 병합 후 `main`의 검사는 `push` 이벤트로 실행됐다.

1. 새 검증 구성의 PR **Checks**에서 **Functional Tests / Browser E2E / SAST / SCA** 네 Job을 확인한다. PR #1과 위 초기 main 실행은 브라우저 Job 추가 전의 세 Job 이력이다.
2. [main Push 실행](https://github.com/taehyeon-git/LayerScope/actions/runs/51243774493)에서 `event: push`, 브랜치 `main`, 머지 SHA `9cef8fb08539b3fe6971cece5955dbff6b104617`, 각 Job의 성공 상태와 실제 실행 로그를 확인한다. 앞선 [PR 실행](https://github.com/taehyeon-git/LayerScope/actions/runs/51242281323)은 별도 이력이다.
3. 실행 페이지의 artifact **functional-tests-report**, **sast-report**, **sca-report**를 내려받아 XML·JSON의 테스트 수, 분석 범위, 취약점·처리 오류·skip을 확인한다. 보관본은 [github-actions-run-1](evidence/github-actions-run-1/)에 있다.
4. 이후 PR에 변경을 Push하면 검사가 다시 실행된다. 새 실행은 해당 새 커밋의 결과로 판단하고, 이전 성공 링크를 새 커밋의 성공 증거로 사용하지 않는다.
5. 별도 승인을 받아 브랜치 보호 또는 ruleset에서 네 검사를 필수로 설정한다. 워크플로 파일만 추가한다고 병합이 자동 차단되지는 않는다.

B307의 원격 실패·성공도 확인하려면, 사용자가 명시적으로 승인한 격리 실습 PR에서 fixture를 추가한 커밋과 제거한 커밋을 순서대로 검증한다. 위험 파일을 `main`에 병합하지 않는다.

## 8. 남아 있는 한계

- GitHub Actions의 이번 Ubuntu 실행은 검증했지만 다른 Python 버전·운영체제·runner 이미지 전체를 검증한 것은 아니다. actionlint는 별도의 정적 검증이다.
- 실제 Chromium 브라우저의 위 7개 E2E 흐름을 검증했다. 초기 SkyDive 제어 세션의 URL 허용 여부 확인 실패는 과거 이력으로 유지한다. 네이티브 데스크톱 파일 대화상자, 다른 브라우저 엔진과 모든 화면 크기를 확인한 것은 아니다.
- Python 도구의 SCA는 Chromium 실행 파일이나 OS 라이브러리 전체의 취약점 검사까지 포함하지 않는다.
- CI Chrome 버전은 runner 이미지에 포함된 버전을 따르며 별도로 고정하지 않았다. 실제 브라우저 채널·버전·sandbox 설정은 각 실행의 `browser-info.json`에 기록한다.
- 버전은 고정했지만 배포 파일 해시·OS별 lock·runner 이미지 digest까지 고정하지 않았다. 도구와 데이터베이스가 갱신되면 결과가 달라질 수 있다.
- Bandit은 Python 코드의 알려진 패턴만, SCA는 알려진 패키지 취약점만 검사한다. JavaScript·HTML·업무 로직·운영체제 전체 보안은 검증하지 않는다.
- 5 MiB 읽기 제한은 multipart 전체 수신의 자원 제한과 같지 않다. 100개 반환 제한도 CPU 사용량 상한을 보장하지 않는다.
- 파싱 예외의 넓은 처리는 내부 결함도 400으로 보이게 할 수 있다. HTTP는 단일 TCP 패킷의 평문 첫 줄만 식별한다.
- TestClient의 폐기 예정 경고는 향후 `httpx2` 전환 검토가 필요하다. 브랜치 보호와 배포 정책은 적용하지 않았다.

## 9. 추가 연구 과제

DAST로 격리된 업로드 API의 오류·요청 제한을 검증하고, 컨테이너 이미지 검사와 CPU·메모리 제한으로 파싱을 격리한다. CycloneDX 등 SBOM으로 직접·전이 의존성 변화를 기록하고, 해시 기반 설치와 Actions SHA 업데이트 검토를 도입한다. 이후 서명·출처 검증, 승인된 artifact만 배포하는 정책, 정기 감사와 자동 업데이트 PR로 확장한다.

## 10. 학습 설명

1. **CI:** 코드 변경마다 같은 시험을 자동으로 치르게 한다. 개발자 PC에서만 성공하던 변경을 합치기 전에 발견할 기회를 만든다.
2. **기능 테스트와 회귀:** 정상 업로드뿐 아니라 잘못된 파일·크기 경계를 입력해 기대 응답을 확인한다. 이후 수정이 기존 기능을 깨뜨리면 다시 실패한다.
3. **SAST와 SCA:** SAST는 우리가 작성한 코드의 위험한 사용법을 찾고, SCA는 가져다 쓰는 라이브러리의 알려진 문제를 찾는다. 서로 대신할 수 없다.
4. **보안 게이트와 최소 권한:** 검사 실패가 Job 실패로 남아야 수정할 동기가 생긴다. 검사에 필요한 읽기 권한만 주면 CI 자격 증명의 영향 범위도 줄일 수 있다.
5. **재현성과 증거:** 버전 고정은 검사 대상을 설명할 수 있게 하고, 명령·종료 코드·원본 보고서는 주장을 검토할 수 있게 한다. 탐지→분석→수정→같은 검사 재실행이 실제 개선을 보여 준다.
