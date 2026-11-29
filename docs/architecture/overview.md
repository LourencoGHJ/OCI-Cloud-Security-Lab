# Cloud CI — Architecture overview

## System boundary

Cloud CI is an offline static analysis tool. It reads Terraform files from a local directory and produces explainable security findings. It does not authenticate to cloud providers, query live resources, deploy infrastructure, or modify source files.

## Processing flow

1. The CLI validates the input directory.
2. The scanner discovers Terraform `.tf` files recursively.
3. The initial rule set inspects supported AWS resource patterns.
4. Each violation becomes a normalized `Finding`.
5. The CLI renders text or JSON output.
6. The configured severity threshold determines the process exit code.

## Trust boundaries

- Repository content is untrusted input.
- The scanner runs without cloud credentials.
- CI receives read-only repository permissions.
- No pull-request code is executed with cloud deployment privileges.

## Current limitations

The current scanner uses deliberately narrow source-pattern checks. It does not fully parse HCL, resolve variables, evaluate modules, process dynamic blocks, or understand provider defaults. Detection results must not be treated as proof that a deployed environment is secure.
