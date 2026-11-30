# AWS policy catalogue

Cloud CI evaluates the following focused checks against literal values in parsed HCL. It does not evaluate variables, expressions, module outputs, provider defaults, dynamic blocks, or deployed state.

| Rule | Resource | Detection | Severity |
|---|---|---|---|
| CS-AWS-001 | aws_security_group | Nested ingress/egress CIDR list contains 0.0.0.0/0 or ::/0 | HIGH |
| CS-AWS-002 | aws_s3_bucket | ACL is public-read or public-read-write | CRITICAL |
| CS-AWS-003 | aws_db_instance | publicly_accessible = true | HIGH |
| CS-AWS-004 | aws_db_instance | storage_encrypted = false | HIGH |
| CS-AWS-005 | aws_db_instance | deletion_protection = false | MEDIUM |
| CS-AWS-006 | aws_s3_bucket_versioning | Versioning status is explicitly Disabled | MEDIUM |
| CS-AWS-007 | aws_s3_bucket_public_access_block | Any Block Public Access flag is explicitly false | HIGH |

## Interpretation

- A finding is evidence of a risky source configuration, not proof of exploitability.
- Absence of findings is not proof that a configuration is secure.
- Only explicit literal values are evaluated; omitted attributes and expressions are not assumed safe or unsafe.
- Diagnostics indicate files that could not be fully parsed.
- Review every finding against the intended architecture before changing infrastructure.

## Rule development requirements

Every new rule must include a stable identifier, rationale, severity, evidence, remediation guidance, secure and vulnerable fixtures, and regression tests.