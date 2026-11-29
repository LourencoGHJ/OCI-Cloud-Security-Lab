# Policy engine

## Current design

Provider checks live in separate modules under `src/cloud_ci/policies/`. The scanner
is responsible for file discovery and resource-block extraction; provider policy
modules evaluate the extracted resource body and return normalized `Finding` objects.

The current AWS module supports:

- `CS-AWS-001`: public IPv4 CIDR in a security-group `cidr_blocks` attribute.
- `CS-AWS-002`: public-read or public-read-write ACL in an S3 bucket resource.
- `CS-AWS-003`: `publicly_accessible = true` in an RDS instance resource.

Findings include the exact line containing the matched source expression and the
matched expression as evidence.

## Adding a provider

A new provider should receive its own policy module (for example, `oci.py`). Keep
provider-specific identifiers, severities, evidence, and remediation guidance in
that module. The scanner should only route resource blocks to the relevant provider
policy implementation.

## Known limitations

The current resource extractor is not an HCL parser. It does not evaluate variables,
locals, expressions, module outputs, dynamic blocks, or provider defaults. Regex
checks can miss equivalent configurations and must be treated as narrow indicators.
A maintained HCL parser and explicit unsupported-expression diagnostics are planned
before broad Terraform compatibility is claimed.
