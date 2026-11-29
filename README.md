# Cloud CI

### Cloud Infrastructure Security & Continuous Integration

[![Cloud CI](https://github.com/LourencoGHJ/OCI-Cloud-Security-Lab/actions/workflows/ci.yml/badge.svg)](https://github.com/LourencoGHJ/OCI-Cloud-Security-Lab/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.11%2B-blue)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Cloud CI** is an open-source project for static security analysis of cloud infrastructure configuration. It inspects Terraform files, detects selected risky AWS settings, and produces actionable findings that can be used locally or in a CI pipeline.

The project is designed to demonstrate practical engineering across **Cloud Security, DevSecOps, Infrastructure as Code, Python automation, and secure CI/CD**.

> **Project status:** Early MVP. The current implementation uses narrow, transparent source-pattern checks. It is not a complete HCL semantic analyzer and does not assess live cloud environments.

## Current capabilities

- Recursively discover Terraform `.tf` files.
- Detect selected risky AWS configurations:
  - `CS-AWS-001`: security group rule containing `0.0.0.0/0`.
  - `CS-AWS-002`: S3 bucket configured with a public ACL.
  - `CS-AWS-003`: RDS instance configured as publicly accessible.
- Produce human-readable text or JSON findings.
- Return a non-zero exit code when findings meet the configured severity threshold.
- Run automated tests and lint checks through GitHub Actions.

## Architecture

```mermaid
flowchart TD
    A[Terraform repository] --> B[Cloud CI CLI]
    B --> C[File discovery]
    C --> D[Security checks]
    D --> E[Normalized findings]
    E --> F[Text or JSON output]
    E --> G[CI exit status]
```

## Technology

- Python 3.11+
- pytest
- Ruff
- Terraform / HCL fixtures
- GitHub Actions

All core development and tests run locally. No cloud account, API key, paid scanner, or paid cloud infrastructure is required.

## Quick start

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

Install and test:

```bash
python -m pip install -e ".[dev]"
pytest
ruff check src tests
```

Scan the included fixtures:

```bash
cloud-ci scan examples/fixtures/vulnerable
cloud-ci scan examples/fixtures/vulnerable --format json
cloud-ci scan examples/fixtures/secure
```

The default failure threshold is **HIGH**: CRITICAL and HIGH findings return exit code 1.

## Security boundaries and limitations

Cloud CI performs offline static source analysis. It does not connect to cloud accounts, deploy resources, collect credentials, or modify infrastructure. It does not resolve Terraform variables, expand modules, evaluate dynamic blocks, apply provider defaults, or inspect deployed resources. A clean result is not proof that an environment is secure.

## Roadmap

- [x] Establish Python package and CLI foundation.
- [x] Add initial AWS configuration checks.
- [x] Add secure and intentionally vulnerable fixtures.
- [x] Add automated tests and CI quality checks.
- [ ] Add structured parser diagnostics.
- [ ] Add broader Terraform/HCL semantic analysis.
- [ ] Add OCI and Azure policy coverage.
- [ ] Add SARIF output and HTML audit reports.
- [ ] Add CI security gate configuration and contribution guidance.

## License

MIT. See [LICENSE](LICENSE).
