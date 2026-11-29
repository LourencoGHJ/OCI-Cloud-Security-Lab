# Initial threat model

## Assets

- Terraform configuration reviewed by the tool.
- Security findings and generated reports.
- CI integrity and repository permissions.

## Threats and mitigations

| Threat | Impact | Initial mitigation |
|---|---|---|
| Malformed Terraform input | Scanner crash or misleading result | Input validation, exception handling, regression tests |
| False negative | Insecure configuration passes | Clearly documented parser/rule limitations; secure and vulnerable fixtures |
| Untrusted pull request content | CI workflow abuse | Minimal GitHub token permissions; no cloud credentials |
| Accidental secret commit | Credential exposure | Planned Gitleaks workflow and secret-handling guidance |
| Incorrect severity | Poor remediation priority | Explicit severity rationale and rule tests |

## Non-goals

This threat model is not a formal STRIDE assessment and does not claim complete coverage. It will be expanded as the scanner and CI pipeline mature.
