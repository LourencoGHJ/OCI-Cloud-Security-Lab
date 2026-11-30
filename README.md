# Cloud CI

### Cloud Infrastructure Security & Continuous Integration

[![Cloud CI](https://github.com/LourencoGHJ/OCI-Cloud-Security-Lab/actions/workflows/ci.yml/badge.svg)](https://github.com/LourencoGHJ/OCI-Cloud-Security-Lab/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.11%2B-blue)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Cloud CI** is an open-source, offline security scanner for selected AWS infrastructure configurations written in Terraform. It parses HCL2, evaluates focused security policies against literal resource attributes, and emits actionable findings for local use and CI pipelines.

> **Project status: early MVP.** Policies inspect parsed literal values and nested blocks, but do not evaluate Terraform expressions, variables, module outputs, provider defaults, or deployed resources.

## Current capabilities

- Recursively discover Terraform .tf files and validate HCL2 syntax.
- Report unreadable files, unclosed blocks, and parser errors as diagnostics.
- Evaluate seven AWS policies against parsed HCL resource attributes:
  - CS-AWS-001: unrestricted IPv4 (0.0.0.0/0) or IPv6 (::/0) security-group CIDRs.
  - CS-AWS-002: public-read or public-read-write S3 bucket ACL.
  - CS-AWS-003: RDS instance explicitly configured as publicly accessible.
  - CS-AWS-004: RDS storage encryption explicitly disabled.
  - CS-AWS-005: RDS deletion protection explicitly disabled.
  - CS-AWS-006: S3 bucket versioning explicitly disabled.
  - CS-AWS-007: an S3 Block Public Access control explicitly disabled.
- Include rule ID, severity, resource address, evidence, source location, and remediation.
- Generate text, JSON, SARIF 2.1.0, and self-contained HTML reports.
- Support severity-based CLI exit codes and report files.
- Run tests and lint checks through GitHub Actions.

## Architecture

```mermaid
flowchart TD
    A[Terraform source] --> B[File discovery]
    B --> C[HCL2 parser]
    C --> D[Parsed resource attributes]
    D --> E[AWS policy engine]
    E --> F[Findings and diagnostics]
    F --> G[Text / JSON / SARIF / HTML]
    F --> H[CI exit status]
```

Provider-specific policies live under src/cloud_ci/policies/. Parsing and analysis run locally; no cloud credentials, hosted scanner, or paid service is required.

## Quick start

Requirements: Python 3.11 or newer.

```bash
git clone https://github.com/LourencoGHJ/OCI-Cloud-Security-Lab.git
cd OCI-Cloud-Security-Lab
python -m venv .venv
```

Activate the environment:

**Linux / macOS**
```bash
source .venv/bin/activate
```

**Windows PowerShell**
```powershell
.venv\Scripts\Activate.ps1
```

Install and validate:

```bash
python -m pip install -e ".[dev]"
pytest
ruff check src tests
```

## Usage

```bash
cloud-ci scan examples/fixtures/vulnerable
cloud-ci scan examples/fixtures/vulnerable --format json
cloud-ci scan examples/fixtures/vulnerable --format sarif --output reports/cloud-ci.sarif
cloud-ci scan examples/fixtures/vulnerable --format html --output reports/cloud-ci.html
cloud-ci scan examples/fixtures/secure
```

The default failure threshold is HIGH: CRITICAL and HIGH findings return exit code 1. Use --fail-on MEDIUM, --fail-on LOW, --fail-on INFO, or --fail-on NEVER to change the threshold. Analysis diagnostics return exit code 2 because an incomplete scan must not be reported as a clean result.

## Security boundaries

Policies inspect literal values represented in parsed HCL. They do not evaluate variables, locals, conditional expressions, module outputs, dynamic blocks, or provider defaults. They also do not inspect deployed cloud resources. A risky value hidden behind an unresolved expression may not be detected.

A clean result is not proof that an environment is secure. Findings require review against intended architecture, network controls, identity policies, and operational needs.

## Development

See CONTRIBUTING.md, SECURITY.md, docs/policies/aws.md, and docs/architecture/roadmap.md.

All core development and tests run locally. No cloud account, API key, paid scanner, or paid cloud infrastructure is required.

## License

MIT. See LICENSE.