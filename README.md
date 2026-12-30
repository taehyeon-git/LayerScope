# LayerScope

PCAP 파일을 업로드하면 네트워크 패킷의 TCP/IP 계층과 헤더를 시각화하는 가벼운 웹 애플리케이션입니다. TeamH4C V4C DevSecOps 연구·포트폴리오 실습으로 기능 검사, 보안 분석, 소프트웨어 구성요소 기록을 자동화합니다.

## 서비스 소개

- PCAP·PCAPNG 업로드와 최대 100개 패킷 분석
- Ethernet, IPv4, TCP·UDP 헤더 표시
- 단일 TCP 패킷의 평문 HTTP 첫 줄 식별
- 패킷 선택에 따른 계층별 정보 표시
- Python · FastAPI · Scapy · HTML/CSS/JavaScript

Python 3.14 가상환경에서 설치하고 실행합니다.

```bash
python -m pip install -r requirements.txt
python -m uvicorn main:app --reload
```

브라우저에서 <http://127.0.0.1:8000>을 열고 PCAP 파일을 선택한 뒤 **Analyze**를 누릅니다. 분석된 패킷을 선택하면 해당 패킷의 계층과 필드를 확인할 수 있습니다.

## CI 아키텍처

[security-ci.yml](.github/workflows/security-ci.yml)이 `main` 대상 PR 생성·코드 갱신, `main` Push, 수동 실행을 처리합니다. PR 이벤트가 발생하면 GitHub Actions가 저장소의 YAML을 읽고, 각 Job에서 코드를 내려받아 Python과 고정 의존성을 준비한 다음 명령을 실행합니다.

```mermaid
flowchart LR
    A[Developer] --> B[main 대상 PR / main Push]
    B --> C[GitHub Actions]
    C --> D[Functional Tests: pytest + Browser E2E]
    C --> E[SAST: Bandit]
    C --> F[SCA: pip-audit]
    C --> G[SBOM: CycloneDX 생성·검증]
    D --> H[Job 상태 · 로그 · Artifact]
    E --> H
    F --> H
    G --> H
    H --> I[탐지 → 분석 → 수정 → 재검증]
```

기존 Functional Tests·SAST·SCA를 유지하고 SBOM Job을 추가한 **네 Job** 구성입니다. 브라우저 E2E는 Functional Tests 안의 별도 단계에서 계속 실행합니다. Job들은 서로의 성공을 기다리지 않으며 각자 독립된 실행 환경을 준비합니다.

공식 Actions를 전체 커밋 SHA로 고정하고 `contents: read`, `persist-credentials: false`, Job 시간 제한을 적용했습니다. 프로젝트 Secrets와 `pull_request_target`은 사용하지 않습니다. 실패 후에도 생성된 보고서를 출력·업로드하며 7일 보관합니다. 병합 차단을 강제하려면 별도로 브랜치 보호 또는 ruleset에 필수 검사를 등록해야 합니다.

## 검사 정책

| Job | 검사 범위 | 실패 기준 |
| --- | --- | --- |
| Functional Tests | API·파서·SBOM 검증기 단위 테스트와 실제 Chrome 업로드·패킷 선택 흐름 | 테스트 실패, 실행 오류 또는 브라우저 시작 실패 |
| SAST | 앱과 SBOM 검증 Python 코드; 테스트·가상환경·생성물 제외 | LOW 이상을 포함한 모든 finding 또는 JSON의 분석 처리 오류 |
| SCA | `requirements.txt`의 직접·전이 의존성 및 설치한 개발·검사 도구 전체 | 알려진 취약점 또는 의존성 수집·감사 오류 |
| SBOM | 버전 고정된 런타임 패키지 목록, CycloneDX JSON 형식과 구성요소 일치 여부 | 생성·스키마 검증 실패, 누락·추가·중복 패키지, 버전·purl 불일치 또는 전이 의존성 누락 |

**SAST는 코드의 위험 패턴**, **SCA는 알려진 패키지 취약점**, **SBOM은 사용한 구성요소와 버전 목록**을 확인합니다. SBOM 생성 성공이 취약점 부재를 뜻하지는 않습니다. `always()`는 보고서를 남기려는 설정이며, 앞선 검사 실패를 성공으로 바꾸지 않습니다.

기본 로컬 검사는 다음과 같습니다. 설치·취약점 조회에는 인터넷이 필요하지만 기능 테스트는 합성 패킷을 사용해 스니핑·관리자 권한·외부 서버 없이 실행합니다.

```bash
python -m pip install --upgrade "pip==26.3.1"
python -m pip install -r requirements-sbom.txt
python -m pip check
python -m pytest -q
python -m bandit -r .
python -m pip_audit -r requirements.txt --strict --progress-spinner off --aliases on
python -m pip_audit --strict --progress-spinner off --aliases on
```

브라우저 검사는 별도로 실행합니다.

```bash
python -m pip install -r requirements-e2e.txt
python -m playwright install --only-shell chromium
python -m pytest tests/e2e -m e2e -q --junitxml=reports/e2e.xml
```

Ubuntu CI는 runner의 기설치 Chrome 채널을 사용하고 sandbox를 유지합니다. 기본 로컬 실행과 Ubuntu 준비 명령, SBOM 생성·검증 방법은 [한국어 기술 가이드](docs/SECURITY_CI_KO.md)에 설명합니다.

런타임 SBOM은 다음 명령으로 생성·검증합니다. `reports` 폴더를 먼저 준비합니다.

```bash
python -m cyclonedx_py requirements requirements.txt --output-format JSON --spec-version 1.6 --output-reproducible --validate --output-file reports/sbom.cdx.json
python scripts/validate_sbom_schema.py reports/sbom.cdx.json --summary reports/sbom-schema-validation.json
python scripts/validate_sbom.py --requirements requirements.txt --sbom reports/sbom.cdx.json --summary reports/sbom-validation.json --check-installed
```

CycloneDX 1.6 JSON 형식과 패키지 이름·버전·purl을 검증하고, 설치 메타데이터로 활성 전이 의존성 누락도 확인합니다. `runtime-sbom` Artifact에 JSON, 검증 결과와 입력 requirements 스냅샷을 보관합니다. FastAPI `0.168.4`, Scapy `2.8.0` 등 런타임 패키지 16개가 대상이며 생성 도구 자체는 이 목록에 섞지 않습니다.

## 실제 실행 결과

[PR #3](https://github.com/taehyeon-git/LayerScope/pull/3)은 **2026-12-30 UTC에 `main`으로 병합**됐습니다. 병합 커밋 [`fb8d2ce`](https://github.com/taehyeon-git/LayerScope/commit/fb8d2ce9f1a21a7a40e6c88ce53e17e41136905a)의 [main Push 실행](https://github.com/taehyeon-git/LayerScope/actions/runs/52667025854)에서 **Functional Tests·SAST·SCA·SBOM 네 Job이 모두 성공**했습니다. 아래 결과는 해당 병합 커밋의 실제 보고서와 Artifact를 내려받아 확인한 기록입니다.

| main Job | 실제 확인한 결과 |
| --- | --- |
| Functional Tests | pytest **48개**, Chrome E2E **7개** 통과; 실패·오류·skip 0 |
| SAST | **4파일·378 LOC**, findings/errors 0 |
| SCA | 런타임 **16개**, 생성 도구를 포함한 전체 환경 **74개**; 알려진 취약점·skip 0 |
| SBOM | 런타임 **16개**의 버전·purl과 입력 스냅샷 일치, 설치 패키지 16개·활성 제약 **19개** 대조, strict 1.6 schema 유효, 동일 환경 재생성 비교 성공 |

`main` 실행에서 Artifact 다섯 묶음이 저장됐고, `runtime-sbom`의 **SBOM JSON·목록 검증·스키마 검증·requirements 입력 스냅샷 네 파일**을 모두 다운로드해 확인했습니다. 전체 환경 감사에는 CycloneDX 생성기 `9.0.2`, 라이브러리 `11.14.0`, pip `26.3.1`도 포함됐습니다. Artifact는 실행 페이지에서 확인할 수 있으며 7일 보관합니다.

PR 단계에서도 [구현 커밋 `dff895c` 검사](https://github.com/taehyeon-git/LayerScope/actions/runs/52665481081)와 [최종 PR 검사](https://github.com/taehyeon-git/LayerScope/actions/runs/52666486677)가 모두 성공했습니다. 당시의 [검증 기록](docs/evidence/sbom-github/verification.json), [SBOM JSON](docs/evidence/sbom-github/runtime-sbom/sbom.cdx.json), [목록·전이 검증](docs/evidence/sbom-github/runtime-sbom/sbom-validation.json), [strict schema 결과](docs/evidence/sbom-github/runtime-sbom/sbom-schema-validation.json), [입력 스냅샷](docs/evidence/sbom-github/runtime-sbom/sbom-requirements.txt)은 PR 단계의 원본 증거로 유지합니다.

SBOM 보완의 **2026-12-30 UTC / Windows / Python 3.14.6 로컬 검증**에서 다음 결과를 확인했습니다. [원본 검증 기록](docs/evidence/sbom-local/verification.json).

| 실제 실행한 검사 | 결과 |
| --- | --- |
| pytest | API·파서 30개 + SBOM 검증기 18개 = **48개 통과** |
| 실제 브라우저 E2E | **7개 통과**, 실패·오류·skip 0 |
| Bandit | 앱·검증기 **4파일·378 LOC**, findings/errors 0 |
| 생성 도구를 포함한 전체 환경 SCA | **75개** 패키지, 알려진 취약점·skip 0 |
| CycloneDX JSON·strict schema | **1.6 형식 유효** |
| 런타임 목록·설치 메타데이터 | **고정 16개 = 구성요소 16개**, 활성 의존성 제약 19개 확인 |
| 재생성 | 같은 환경에서 두 번 생성한 바이트·SHA256 동일 |
| 의도적으로 바꾼 복사본 | 버전 불일치·전이 누락·스키마 오류·숨은 metadata 패키지 **4종 모두 종료 1로 거부** |

[생성된 SBOM](docs/evidence/sbom-local/sbom.cdx.json), [strict schema 결과](docs/evidence/sbom-local/sbom-schema-validation.json), [구성요소·전이 검증](docs/evidence/sbom-local/sbom-validation.json), [실패 조건 검증](docs/evidence/sbom-local/negative-validation.json)을 보관했습니다. 실패 실험은 복사본만 변경했으며 정상 SBOM은 유지했습니다. Starlette TestClient 폐기 예정 경고 1건은 숨기지 않았습니다.

기존 구현은 [PR #1](https://github.com/taehyeon-git/LayerScope/pull/1), 브라우저 보완은 [PR #2](https://github.com/taehyeon-git/LayerScope/pull/2)로 `main`에 병합됐습니다. SBOM 추가 전 커밋 `5ce8829`의 [main Push 실행](https://github.com/taehyeon-git/LayerScope/actions/runs/51408901031)에서는 당시 네 Job과 기능 30개·E2E 7개가 통과했습니다. 그 실행의 2파일·119 LOC 및 설치 환경 53개를 새 구성의 결과로 재사용하지 않습니다.

원본 로컬·PR·main 기록은 [evidence/](docs/evidence/)와 [구현 보고서](docs/IMPLEMENTATION_REPORT_KO.md)에 보관합니다. 이번 전체 환경의 Windows 75개와 Ubuntu 74개 차이는 Windows 전용 `colorama` 때문입니다. 패키지 수는 도구 추가·플랫폼 marker에 따라 달라지며, 당시의 `merged: false` 같은 역사적 상태도 현재 결과로 덮어쓰지 않습니다.

## 취약점 수정 사례

| 사례 | 무엇을 탐지했는가 | 분석·수정 | 재검사로 입증한 내용 |
| --- | --- | --- | --- |
| Bandit B307 | 격리 실습 파일의 `eval(user_input)`; Medium severity / High confidence, 종료 1 | 웹 앱과 연결하지 않은 위험 fixture를 제거 | 같은 검사·정책에서 B307과 처리 오류가 없어지고 종료 0으로 바뀜 |
| pip 취약점 | 개발 도구 pip 26.1.2의 `PYSEC-2026-3721` / `CVE-2026-13346` / `GHSA-qwm4-qh6w-59xr` | 수정 버전 26.2.0 이상을 확인하고 26.3.1에 고정 | pip 26.3.1이 실제 포함된 전체 환경 감사에서 알려진 취약점 0; 기능 테스트와 SAST도 재통과 |

B307은 **실제 로컬 실패→수정→성공 실험**이며 함수를 실행하지 않았습니다. 위험 fixture가 최종 앱에 없다는 사실과 탐지 규칙·실패 기준을 유지했다는 사실을 함께 확인했습니다. [수정 전](docs/evidence/b307-before.json), [수정 후](docs/evidence/b307-after.json), [실험 메타데이터](docs/evidence/b307-experiment.json).

pip 보고서의 같은 식별자 두 항목은 **고유 취약점 한 건의 중복 기록**입니다. 앱 API의 결함이나 오탐으로 처리하지 않고 개발·공급망 의존성 문제로 분류했습니다. [수정 전 감사](docs/evidence/pip-audit-dev-before.json), [수정 후 감사](docs/evidence/pip-audit-dev.json), [공식 Advisory](https://github.com/advisories/GHSA-qwm4-qh6w-59xr).

별도로 Ubuntu의 `No usable sandbox!` 오류는 테스트 이전의 **CI 실행 환경 문제**였습니다. sandbox를 유지한 채 공식 Chrome 채널로 수정했고, [후속 main 실행](https://github.com/taehyeon-git/LayerScope/actions/runs/51408901031)에서 E2E 7개 통과를 확인했습니다. 실패를 무시하거나 검사를 생략해 통과시키지 않았습니다.

이번 SBOM 검증기도 실패 조건을 실제 CLI로 확인했습니다. FastAPI 버전을 `0.0.0`으로 바꾼 복사본은 버전 불일치로, requirements와 SBOM에서 `h11`을 함께 뺀 복사본은 설치된 Uvicorn의 전이 의존성 누락으로 거부됐습니다. 알 수 없는 최상위 필드는 strict schema에서 거부됐습니다. 스키마를 통과한 `metadata.component`의 숨은 라이브러리도 목록 검증에서 거부해 형식 유효성과 내용 정확성을 따로 검사한다는 점을 확인했습니다. [부정 검증 기록](docs/evidence/sbom-local/negative-validation.json).

## 한계

- SAST는 알려진 Python 위험 패턴을, SCA는 조회 시점의 알려진 패키지 취약점을 확인합니다. 앱 전체의 안전성을 증명하지 않습니다.
- SBOM의 범위는 런타임 `requirements.txt`입니다. 개발 도구, Chrome 실행 파일, 운영체제 라이브러리 전체를 담은 SBOM은 아닙니다.
- requirements 기반 생성만으로 빠진 전이 의존성이 자동 발견되는 것은 아닙니다. 고정 목록과 설치 메타데이터의 일치·전이 의존성 검증을 별도로 수행합니다. 완전한 런타임 의존성 그래프를 제공한다고 주장하지 않습니다.
- 패키지 버전은 고정했지만 배포 파일 해시·OS별 lock·runner 이미지·CI Chrome 버전까지 고정하지 않았습니다.
- 브라우저 검증은 지정한 headless Chrome/Chromium 흐름입니다. 네이티브 파일 대화상자, 다른 엔진과 모든 화면 크기는 포함하지 않습니다.
- 업로드 크기·반환 패킷 수 제한이 multipart 전체 수신이나 파서 CPU 사용량 상한을 보장하지는 않습니다.
- B307의 원격 실패→성공 실험, 배포·브랜치 보호, DAST·컨테이너·OS 취약점 검사는 수행하지 않았습니다. 향후 SBOM 차이 추적·서명·출처 검증과 승인된 배포 정책으로 확장할 수 있습니다.
