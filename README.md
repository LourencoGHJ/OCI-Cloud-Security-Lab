# Cloud CI

### Cloud Infrastructure Security & Continuous Integration

[![Cloud CI](https://github.com/LourencoGHJ/OCI-Cloud-Security-Lab/actions/workflows/ci.yml/badge.svg)](https://github.com/LourencoGHJ/OCI-Cloud-Security-Lab/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.11%2B-blue)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Cloud CI** is an open-source, offline security scanner for selected cloud infrastructure
configurations written in Terraform. It identifies a deliberately limited set of risky
AWS resource settings and emits findings that can be consumed locally or by CI pipelines.

The project demonstrates practical engineering across Cloud Security, DevSecOps,
Infrastructure as Code, Python automation, security testing, and CI/CD.

> **Project status: early MVP.** Checks are source-pattern based and limited to the
> documented rules below. Cloud CI is not yet a complete HCL semantic analyzer and
> does not assess live cloud environments.

## Current capabilities

- Recursively discover Terraform `.tf` files.
- Detect selected risky AWS source configurations:
  - `CS-AWS-001`: an AWS security group contains `0.0.0.0/0` in `cidr_blocks` or `::/0` in `ipv6_cidr_blocks`.
  - `CS-AWS-002`: an S3 bucket resource uses a `public-read` or `public-read-write` ACL.
  - `CS-AWS-003`: an RDS instance sets `publicly_accessible = true`.
- Include evidence, resource address, source file, and remediation guidance in findings.
- Report unreadable files and unclosed resource blocks as diagnostics rather than silently
  treating them as clean scans.
- Generate text, JSON, SARIF 2.1.0, and self-contained HTML reports.
- Return a configurable non-zero exit code when findings meet the selected severity.
- Run automated tests and lint checks through GitHub Actions.

## Architecture

```mermaid
flowchart TD
    A[Terraform source] --> B[File discovery]
    B --> C[Resource block extraction]
    C --> D[AWS source-level checks]
    D --> E[Findings and diagnostics]
    E --> F[Text / JSON / SARIF / HTML]
    E --> G[CI exit status]
```

Provider-specific checks are isolated under `src/cloud_ci/policies/`; the AWS policy
catalogue and policy-engine design are documented under `docs/`.

The current extractor handles balanced resource blocks and ignores braces inside
quoted strings and comments. It does **not** fully interpret HCL expressions,
variables, modules, provider defaults, dynamic blocks, or deployed resources.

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

Scan the included fixtures:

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

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Scan completed; no finding met the configured threshold |
| `1` | One or more findings met the configured threshold |
| `2` | Invalid input, report-write failure, or incomplete analysis diagnostics |

## Reports

- **Text:** concise terminal output.
- **JSON:** summary, findings, and diagnostics.
- **SARIF 2.1.0:** findings for compatible code-scanning integrations.
- **HTML:** self-contained report suitable for sharing as a local artifact.

## Security boundaries and limitations

Cloud CI performs offline static source analysis. It does not connect to cloud accounts,
deploy resources, collect credentials, or modify infrastructure. It does not resolve
Terraform variables, expand modules, evaluate dynamic blocks, apply provider defaults,
or inspect deployed resources. The current checks may miss equivalent configurations
expressed through variables, locals, modules, or alternative HCL forms.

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
