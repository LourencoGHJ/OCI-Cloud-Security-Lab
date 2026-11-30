# Engineering roadmap

## Implemented in the current foundation

- Offline discovery of Terraform files.
- HCL2 parser-backed syntax validation.
- Explicit diagnostics for unreadable files, unclosed blocks, and invalid syntax.
- Parsed-attribute AWS policy evaluation for seven focused checks.
- Nested security-group ingress/egress CIDR inspection.
- Findings with severity, evidence, source location, and remediation.
- Text, JSON, SARIF 2.1.0, and self-contained HTML reports.
- Configurable severity threshold and CI exit codes.
- Automated pytest and Ruff checks through GitHub Actions.

## Next engineering milestones

1. Add Terraform expression and variable-aware analysis without executing plans.
2. Add more AWS policies with secure and vulnerable fixtures.
3. Add SARIF upload workflow examples and document GitHub Code Scanning setup.
4. Add an OCI policy module and test fixtures.
5. Add an Azure policy module and test fixtures.
6. Add policy metadata/catalogue generation and stable rule documentation.
7. Publish a tagged release after all CI and installation workflows are verified.

## Explicit non-goals

- Live cloud account scanning.
- Automatic infrastructure remediation.
- Credential collection.
- Paid APIs, hosted services, or required cloud resources.