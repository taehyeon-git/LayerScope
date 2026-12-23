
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
preserved. Implementation branch: `feat/security-ci`.

```mermaid
flowchart LR
    Developer --> PR[GitHub PR to main / push to main]
    PR --> Actions[GitHub Actions]
    Actions --> Tests[Functional Tests: pytest]
    Actions --> SAST[SAST: Bandit]
    Actions --> SCA[SCA: pip-audit]
    Tests --> Results[Job status, logs and reports]
    SAST --> Results
    SCA --> Results
    Results --> Review[Analyze, fix and verify again]
```

The [workflow](.github/workflows/security-ci.yml) runs three independent jobs
on `main` pushes and pull requests targeting `main`; manual runs are also
available after the workflow is published. It uses Python 3.14, read-only
repository permissions, official Actions pinned to full commit SHAs, and no
project secrets. Reports are retained as artifacts for seven days, including
reports produced by failed checks. Branch protection must separately require
these checks before merging.

| Check | Purpose | Failure policy |
| --- | --- | --- |
| pytest | Offline API, upload boundaries, protocol fields and packet limit | Any test or execution failure |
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

Both requirements files pin the versions actually installed and validated,
including transitive dependencies. The original requirements had no version
pins, so the original developer's installed versions are unknown. Tests use
synthetic Scapy packets; no network capture, administrator rights or external
server is needed. Dependency installation and vulnerability lookups need
network access. See the [Korean guide](docs/SECURITY_CI_KO.md) for Windows and
Bash commands without virtual-environment activation.

Actual local results on Windows / CPython 3.14.6:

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

**Verification limits:** the PR remains unmerged, and deployment and branch
protection changes were not performed. The B307 failure/remediation experiment
was local; the successful remote run verifies the final pipeline. SkyDive computer
control stopped because it could not verify the
current browser URL's allowed status; browser upload and packet selection
remain unverified. SAST and SCA do not prove absence of vulnerabilities, and
these files do not yet lock distribution hashes or runner images. Multipart
resource limits, parser isolation, JavaScript checks, DAST, container scanning,
SBOMs and approved deployment policies are future work.
