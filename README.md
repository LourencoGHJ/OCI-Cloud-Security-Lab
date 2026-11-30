# Cloud CI

### Cloud Infrastructure Security & Continuous Integration

[![Cloud CI](https://github.com/LourencoGHJ/OCI-Cloud-Security-Lab/actions/workflows/ci.yml/badge.svg)](https://github.com/LourencoGHJ/OCI-Cloud-Security-Lab/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.11%2B-blue)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Cloud CI** is an open-source, offline security scanner for selected cloud infrastructure
configurations written in Terraform. It validates HCL syntax, inspects selected AWS
resource settings, and emits actionable findings for local use and CI pipelines.

The project demonstrates practical engineering across Cloud Security, DevSecOps,
Infrastructure as Code, Python automation, security testing, and CI/CD.

> **Project status: early MVP.** HCL syntax is validated with the MIT-licensed
> `python-hcl2` parser. The security policies remain deliberately limited and do not
> evaluate Terraform variables, module expansion, provider defaults, or deployed resources.

## Current capabilities

- Recursively discover Terraform `.tf` files.
- Parse and validate HCL2 syntax before applying security checks.
- Report unreadable files, unclosed resource blocks, and HCL parser errors as diagnostics.
- Detect selected risky AWS source configurations:
  - `CS-AWS-001`: an AWS security group contains `0.0.0.0/0` in `cidr_blocks` or `::/0` in `ipv6_cidr_blocks`.
  - `CS-AWS-002`: an S3 bucket resource uses a `public-read` or `public-read-write` ACL.
  - `CS-AWS-003`: an RDS instance sets `publicly_accessible = true`.
- Include evidence, resource address, source file, and remediation guidance in findings.
- Generate text, JSON, SARIF 2.1.0, and self-contained HTML reports.
- Return a configurable non-zero exit code when findings meet the selected severity.
- Run automated tests and lint checks through GitHub Actions.

## Architecture

```mermaid
flowchart TD
    A[Terraform source] --> B[File discovery]
    B --> C[HCL2 syntax parser]
    C --> D[Resource block extraction]
    D --> E[AWS source-level policies]
    E --> F[Findings and diagnostics]
    F --> G[Text / JSON / SARIF / HTML]
    F --> H[CI exit status]
```

Provider-specific checks live under `src/cloud_ci/policies/`. HCL parsing is performed
locally by `python-hcl2`; no remote service or cloud credentials are involved.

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

Install and test:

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

The default failure threshold is **HIGH**: CRITICAL and HIGH findings return exit code
`1`. Use `--fail-on MEDIUM`, `--fail-on LOW`, `--fail-on INFO`, or `--fail-on NEVER`
to change the threshold. Analysis diagnostics return exit code `2`, because an incomplete
scan must not be reported as a clean result.

## Security boundaries and limitations

Cloud CI performs offline static source analysis. The parser validates HCL syntax, but
the current policies are still narrow source-pattern checks. The scanner does not resolve
Terraform variables, evaluate expressions, expand modules, apply provider defaults,
or inspect deployed resources. Equivalent configurations expressed through variables,
locals, modules, or dynamic blocks may not be detected.

A clean result is **not proof** that an environment is secure. Findings require review
in the context of network controls, identity policies, and intended architecture.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md),
the [AWS policy catalogue](docs/policies/aws.md), and the
[engineering roadmap](docs/architecture/roadmap.md).

All core development and tests run locally. No cloud account, API key, paid scanner,
or paid cloud infrastructure is required.

## License

MIT. See [LICENSE](LICENSE).
