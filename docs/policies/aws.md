# AWS policy catalogue

Cloud CI currently implements the following source-level checks for selected Terraform
resource blocks. These checks are intentionally narrow and do not resolve variables,
module outputs, provider defaults, dynamic blocks, or deployed state.

| Rule | Resource | Detection | Severity |
|---|---|---|---|
| CS-AWS-001 | `aws_security_group` | A `cidr_blocks` list contains `0.0.0.0/0` or an `ipv6_cidr_blocks` list contains `::/0` | HIGH |
| CS-AWS-002 | `aws_s3_bucket` | An ACL is `public-read` or `public-read-write` | CRITICAL |
| CS-AWS-003 | `aws_db_instance` | `publicly_accessible = true` | HIGH |

## Interpretation

- A finding is evidence of a risky source configuration, not proof of exploitability.
- Absence of findings is not proof that a configuration is secure.
- Diagnostics indicate files or resource blocks that could not be fully processed.
- Review every finding in the context of network controls, identity policies, and
  the intended architecture before changing infrastructure.

## Rule development requirements

Every new rule must include a stable identifier, rationale, severity, evidence,
remediation guidance, secure and vulnerable fixtures, and regression tests.
