
# LayerScope

A lightweight web application for visualizing network
packet structures and TCP/IP protocol layers.

## Overview

LayerScope analyzes PCAP files and displays packet
information organized by network protocol layers.

## Features

- PCAP file upload
- Ethernet frame analysis
- IPv4 packet analysis
- TCP/UDP header inspection
- Basic HTTP identification
- Interactive packet visualization

## Tech Stack

- Python
- FastAPI
- Scapy
- HTML / CSS / JavaScript

## Installation

```bash
pip install -r requirements.txt
```

## Run

```bash
python -m uvicorn main:app --reload
```

Open http://127.0.0.1:8000 in your browser.

## Usage

Upload a PCAP file and select a packet to inspect
its protocol layers and header fields.

## DevSecOps Security Pipeline

This portfolio exercise adds repeatable functional and security checks for the
TeamH4C V4C DevSecOps study. The existing Python application and web UI are
preserved. The initial implementation in `feat/security-ci` was merged into
`main` through [PR #1](https://github.com/taehyeon-git/LayerScope/pull/1).

```mermaid
flowchart LR
    Developer --> PR[GitHub PR to main / push to main]
    PR --> Actions[GitHub Actions]
    Actions --> Tests[Functional Tests: pytest]
    Actions --> SAST[SAST: Bandit]
    Actions --> SCA[SCA: pip-audit]
    Actions --> Browser[Browser E2E: Playwright + Chromium]
    Tests --> Results[Job status, logs and reports]
    SAST --> Results
    SCA --> Results
    Browser --> Results
    Results --> Review[Analyze, fix and verify again]
```

The [workflow](.github/workflows/security-ci.yml) runs four independent jobs
on `main` pushes and pull requests targeting `main`; manual runs are also
available after the workflow is published. It uses Python 3.14, read-only
repository permissions, official Actions pinned to full commit SHAs, and no
project secrets. Reports are retained as artifacts for seven days, including
reports produced by failed checks. Branch protection must separately require
these checks before merging.

| Check | Purpose | Failure policy |
| --- | --- | --- |
| pytest | Offline API, upload boundaries, protocol fields and packet limit | Any test or execution failure |
| Playwright + Chromium | Real-browser upload, rendering and packet selection against the local app | Any browser test or execution failure |
| Bandit | Static Python security analysis | Every finding, including LOW severity, or processing error; no rules skipped |
| pip-audit | Known vulnerabilities in runtime and development dependencies | Any known vulnerability or audit error; strict dependency collection |

For local checks, create a Python 3.14 virtual environment, activate it, and run:

```bash
python -m pip install --upgrade "pip==26.3.1"
python -m pip install -r requirements-dev.txt
python -m pip check
python -m pytest -q
python -m bandit -r .
python -m pip_audit -r requirements.txt --strict --progress-spinner off --aliases on
python -m pip_audit --strict --progress-spinner off --aliases on
```

The default pytest selection runs the API/parser tests and excludes the `e2e`
marker. To run the separate browser checks, install the E2E dependency layer and
Chromium headless shell, then select that marker explicitly:

```bash
python -m pip install -r requirements-e2e.txt
python -m playwright install --only-shell chromium
python -m pytest tests/e2e -m e2e -q --junitxml=reports/e2e.xml
```

The Windows/local default uses the Playwright Chromium headless shell. Ubuntu CI
uses the runner's preinstalled Google Chrome with
`LAYERSCOPE_E2E_BROWSER_CHANNEL=chrome`; it installs `libatomic1`, runs
`python -m playwright install-deps chromium`, and records `google-chrome --version`.
The fixture requests `chromium_sandbox=True` for both browser choices and writes
the selected channel, actual version and sandbox setting to
`reports/e2e/browser-info.json`.
The E2E job uploads `reports/e2e.xml` and `reports/e2e/` as
`browser-e2e-report`, including failure screenshots and traces. The SCA job
installs the E2E dependency layer so its installed-environment audit also covers
the Python browser tooling.

The runtime and development requirements pin the versions actually installed
and validated, including transitive dependencies. `requirements-e2e.txt` adds
the pinned Playwright browser-test layer. The original requirements had no version
pins, so the original developer's installed versions are unknown. Tests use
synthetic Scapy packets; no network capture, administrator rights or external
server is needed. Dependency installation and vulnerability lookups need
network access. See the [Korean guide](docs/SECURITY_CI_KO.md) for Windows and
Bash commands without virtual-environment activation.

Initial local baseline on Windows / CPython 3.14.6, before the browser-test layer:

- pytest: **30 passed**, one TestClient deprecation warning.
- Bandit: **0 findings, 0 processing errors**, two application files / 119 LOC.
- Runtime SCA: **0 known vulnerabilities** in 16 resolved packages at audit time.
- Installed runtime and development environment SCA: **52/52 packages audited,
  0 skipped, 0 known vulnerabilities**, including pip 26.3.1.
- `actionlint` 1.7.12: workflow static validation passed.
- Real loopback Uvicorn HTTP smoke: **6/6 passed**; this does not verify browser interactions.

Actual Ubuntu 26.04.1 / CPython 3.14.11 GitHub Actions verification also passed for source commit
[`5115dfa`](https://github.com/taehyeon-git/LayerScope/commit/5115dfa4c45403c6a7d8943f77809f748ec4d2d4)
in [PR #1](https://github.com/taehyeon-git/LayerScope/pull/1).
The [verified Security CI run](https://github.com/taehyeon-git/LayerScope/actions/runs/51242281323)
completed successfully on 2026-12-23: **30 tests passed** with one warning, Bandit reported
**0 findings / 0 errors**, runtime SCA audited **16 packages**, and the installed
environment SCA audited **51 packages with 0 vulnerabilities / 0 skipped**.
The Ubuntu count is one lower than Windows because `colorama` has a Windows-only
marker. The audit includes pip 26.3.1 and packaging 26.4. Downloaded
[artifacts and verification metadata](docs/evidence/github-actions-run-1/) preserve
the observed results. The earlier [local validation record](docs/evidence/validation.json)
remains a separate historical snapshot.

[PR #1](https://github.com/taehyeon-git/LayerScope/pull/1) was merged on
2026-12-23 at 04:06:17 UTC as commit
[`9cef8fb`](https://github.com/taehyeon-git/LayerScope/commit/9cef8fb08539b3fe6971cece5955dbff6b104617).
The [main Push run](https://github.com/taehyeon-git/LayerScope/actions/runs/51243774493)
also passed all three jobs. Its downloaded reports confirm **30 tests passed**,
Bandit **0 findings / 0 errors**, and **0 known vulnerabilities / 0 skipped**
across 16 runtime and 51 installed-environment packages. The
[main verification record](docs/evidence/main-merge/summary.json) is separate
from the earlier PR and local snapshots.

The browser follow-up was verified locally with Playwright **1.66.1** and
Chromium headless shell **161.0.8219.4**: **7 E2E tests passed**, with one
TestClient deprecation warning and no failures, errors or skipped tests.
The tests cover initial rendering, PCAP upload and HTTP-to-UDP packet selection,
PCAPNG upload, and empty/corrupt/invalid-extension/oversized upload errors that
clear previous results. The default API/parser suite also passed **30 tests**
with the 7 E2E cases deselected. The expanded Python environment audit covered
**54 packages with 0 known vulnerabilities / 0 skipped**; Bandit remained at
**0 findings / 0 processing errors** across the two application files.
See the [local browser verification record](docs/evidence/browser-e2e-local/validation.json),
[E2E JUnit](docs/evidence/browser-e2e-local/e2e.xml), and
[upload/packet-selection screenshot](docs/evidence/browser-e2e-local/upload-and-selection.png).

The [first PR #2 CI run](https://github.com/taehyeon-git/LayerScope/actions/runs/51406776972)
passed Functional Tests, SAST and SCA, but Browser E2E failed during browser startup
with `No usable sandbox!`. This was a runner environment failure: Ubuntu's
AppArmor policy distinguishes downloaded Chromium binaries from packaged Chrome.
The CI configuration now selects the runner's existing Chrome channel while
keeping Chromium sandboxing enabled. The [failure summary](docs/evidence/browser-ci-environment-failure/summary.json)
and [startup log](docs/evidence/browser-ci-environment-failure/startup.log) preserve
the original failure. A subsequent CI run is needed to verify the revised choice.

The isolated `lab/bandit-b307` worktree demonstrated detection and remediation:
adding an uncalled `eval` fixture produced **B307 / exit 1**; removing it and
running the same scan produced **exit 0**. The fixture was never connected to
the app or executed, and is absent from the final implementation and lab HEAD.
Development-tool auditing also identified pip 26.1.2's known vulnerability;
the fixed version is pinned to 26.3.1 and the full environment audit passed.
The runtime requirements audit resolves transitive dependencies; the second
audit checks the actual installed environment, including packaging tools.
Full results and the remediation record
are in the [Korean implementation report](docs/IMPLEMENTATION_REPORT_KO.md),
[validation metadata](docs/evidence/validation.json), and
[B307 evidence](docs/evidence/b307-experiment.json).

**Verification limits:** deployment and branch protection changes were not
performed. The B307 failure/remediation experiment
was local; the successful remote runs verify the pipeline snapshots linked above.
The earlier SkyDive control session stopped because it could not verify the
current browser URL's allowed status. The new Playwright tests verify the listed
flows in headless Chromium; native desktop file dialogs, other browser engines
and broader UI scenarios are outside that test scope.
CI Chrome follows the runner image rather than a pinned browser version; each
run's `browser-info.json` records the browser actually used.
SAST and SCA do not prove absence of vulnerabilities, and
these files do not yet lock distribution hashes or runner images. Multipart
resource limits, parser isolation, JavaScript security checks, DAST, container scanning,
SBOMs and approved deployment policies are future work.
