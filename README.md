# CloudSentinel
### Cloud Security Posture & Infrastructure Assurance Platform

[![CI](https://github.com/LourencoGHJ/OCI-Cloud-Security-Lab/actions/workflows/ci.yml/badge.svg)](https://github.com/LourencoGHJ/OCI-Cloud-Security-Lab/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.11%2B-blue)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

CloudSentinel is an open-source security engineering project for inspecting Terraform configurations, identifying selected risky settings, and producing explainable findings. The core workflow runs locally and in GitHub Actions without cloud credentials or paid cloud infrastructure.

> **Status:** Early MVP. The current policy set covers selected AWS Terraform resource patterns. OCI and Azure policy coverage is planned, not yet implemented.

## Current capabilities

- Parse Terraform HCL using `python-hcl2`.
- Recursively inspect `.tf` files.
- Detect selected risky AWS configurations:
  - `CS-AWS-001`: security group rule containing `0.0.0.0/0`.
  - `CS-AWS-002`: S3 bucket configured with a public ACL.
  - `CS-AWS-003`: RDS instance configured as publicly accessible.
- Emit text or JSON findings.
- Return a non-zero exit code when findings meet the configured severity threshold.
- Run automated tests and lint checks in GitHub Actions.

## Architecture

```mermaid
flowchart TD
    A[Terraform files] --> B[CloudSentinel CLI]
    B --> C[HCL parser]
    C --> D[Security policy checks]
    D --> E[Normalized findings]
    E --> F[Text or JSON output]
    E --> G[CI exit status]
```

## Technology

- Python 3.11+
- python-hcl2
- pytest
- Ruff
- GitHub Actions

All core dependencies are open-source. No cloud account, API key, paid scanner, or external service is required for local tests.

## Quick start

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

Install and test:
```bash
python -m pip install -e ".[dev]"
pytest
ruff check src tests
```

Scan the included vulnerable fixture:
```bash
cloudsentinel scan examples/fixtures/vulnerable
cloudsentinel scan examples/fixtures/vulnerable --format json
```

The default CI threshold is HIGH: critical and high findings fail the scan.

## Limitations

This is static source analysis, not a live cloud posture assessment. It does not evaluate Terraform variables, module expansion, provider defaults, remote state, deployed resources, or every possible HCL expression. The initial rules are intentionally narrow and must not be interpreted as proof that an environment is secure.

## Development principles

1. Every rule must have a stable ID, rationale, remediation, and regression test.
2. Findings must identify the file and Terraform resource address.
3. No cloud credentials are required by the default workflow.
4. No paid services are required or permitted for core development.
5. Provider coverage and parser limitations must be documented honestly.

## Roadmap

- [x] Establish Python package and CLI foundation.
- [x] Replace regex block extraction with an HCL parser.
- [x] Add initial AWS policy checks and regression tests.
- [ ] Add structured parse diagnostics.
- [ ] Add OCI-specific policy checks and realistic fixtures.
- [ ] Add SARIF output.
- [ ] Add HTML audit reports.
- [ ] Add secret scanning and dependency security checks.
- [ ] Add CI security gate and contribution workflow.

## License

MIT. See [LICENSE](LICENSE).
