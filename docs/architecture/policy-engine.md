# Policy engine

## Current design

The scanner discovers Terraform files, validates HCL2 syntax with the locally installed
`python-hcl2` parser, extracts resource blocks for source locations, and routes supported
resources to provider-specific policy modules under `src/cloud_ci/policies/`.

The parser prevents malformed HCL from being treated as a successful scan. It does not
evaluate Terraform expressions or resolve values.

The current AWS module supports:

- `CS-AWS-001`: public IPv4 or IPv6 CIDR in a security-group rule.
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

HCL syntax validation is parser-backed, but security policy evaluation remains based on
narrow source patterns. The scanner does not evaluate variables, locals, expressions,
module outputs, dynamic blocks, or provider defaults. It can therefore miss equivalent
configurations expressed indirectly. A future policy engine should consume parsed
resource attributes and distinguish literal values from unevaluated expressions.
