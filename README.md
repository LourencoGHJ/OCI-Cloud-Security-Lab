
### Cloud Security Posture & Infrastructure Assurance Platform

[![CI](https://github.com/LourencoGHJ/OCI-Cloud-Security-Lab/actions/workflows/ci.yml/badge.svg)](https://github.com/LourencoGHJ/OCI-Cloud-Security-Lab/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.11%2B-blue)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

CloudSentinel is an open-source cloud security engineering lab that validates Infrastructure-as-Code (IaC), detects risky cloud configurations, enforces security guardrails, and produces machine-readable findings and human-readable audit reports.

The project is designed to demonstrate practical skills across **Cloud Security, DevSecOps, Infrastructure as Code, security automation, and risk reporting** without requiring a paid cloud account for its core test suite.

> **Project status:** Initial architecture and foundation. This repository does not yet claim production readiness or real-cloud coverage.

## Why this project exists

Cloud environments are frequently exposed by preventable configuration mistakes: public storage, unrestricted ingress, weak identity policies, disabled logging, and unencrypted data. CloudSentinel aims to catch these issues before infrastructure is deployed.

## Core capabilities (roadmap)

| Capability | Description | Status |
|---|---|---|
| IaC security checks | Inspect Terraform files for risky configuration patterns | In progress |
| Policy engine | Evaluate configuration against explicit security rules | Planned |
| Risk scoring | Assign severity and explain the rationale | Planned |
| JSON/SARIF output | Integrate findings with CI and code-scanning workflows | Planned |
| HTML audit report | Produce an evidence-based security report | Planned |
| CI security gate | Fail a pipeline when blocking findings are present | Planned |
| OCI security examples | OCI-oriented Terraform examples and guardrails | Planned |
| Regression tests | Test secure and intentionally vulnerable fixtures | Planned |

## Initial architecture

```mermaid
flowchart TD
    A[Terraform / IaC repository] --> B[CloudSentinel CLI]
    B --> C[File discovery and parsing]
    C --> D[Security policy engine]
    D --> E[Findings and risk scores]
    E --> F[JSON / SARIF report]
    E --> G[HTML audit report]
    F --> H[GitHub Actions security gate]
    G --> I[Audit evidence]
```

## Technology choices

- **Python** — analysis engine and CLI.
- **Terraform / HCL** — infrastructure examples and test fixtures.
- **pytest** — automated regression tests.
- **GitHub Actions** — continuous integration and security gate.
- **JSON / SARIF / HTML** — interoperable findings and reporting.
- **Checkov / Trivy / Gitleaks** — planned complementary scanners; CloudSentinel will focus on explainable custom checks rather than wrapping tools without adding value.

## Repository layout

```text
.
├── .github/
│   └── workflows/
├── docs/
│   ├── architecture/
│   ├── threat-model/
│   └── decisions/
├── examples/
│   ├── terraform/
│   └── fixtures/
│       ├── vulnerable/
│       └── secure/
├── reports/
├── src/
│   └── clouds​​entinel/
├── tests/
├── .gitignore
├── LICENSE
├── pyproject.toml
└── README.md
```

## Quick start

Requirements: Python 3.11 or newer.

```bash
git clone https://github.com/LourencoGHJ/OCI-Cloud-Security-Lab.git
cd OCI-Cloud-Security-Lab
python -m venv .venv
```

Linux / macOS:

```bash
source .venv/bin/activate
```

Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

Install development dependencies:

```bash
python -m pip install -e ".[dev]"
pytest
```

The scanner CLI will be documented here as the first functional milestone is implemented.

## Security model

CloudSentinel is an **offline static analysis tool** in its initial phase. It does not connect to cloud accounts, deploy resources, collect credentials, or modify infrastructure. Findings are based on inspected repository content and must be validated against the target provider and deployed environment.

## License

MIT. See [LICENSE](LICENSE).
