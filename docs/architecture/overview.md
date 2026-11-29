# Architecture overview

## System boundary

CloudSentinel v0.1 is an offline static analysis tool. It reads Terraform files from a local directory and produces findings. It does not authenticate to a cloud provider, query live resources, deploy infrastructure, or modify source files.

## Processing flow

1. CLI validates the input directory.
2. Scanner discovers `.tf` files.
3. Initial rule set inspects supported resource blocks.
4. Each violation becomes a normalized Finding.
5. CLI renders text or JSON.
6. The configured severity threshold determines the process exit code.

## Trust boundaries

- Repository content is untrusted input.
- The scanner runs without cloud credentials.
- CI receives read-only repository permissions.
- No pull-request code is executed with cloud deployment privileges.

## Current limitations

The first scanner uses a deliberately small brace-balanced extractor for controlled fixtures. It does not fully parse HCL, resolve variables, evaluate modules, process dynamic blocks, or understand provider defaults. Detection results must not be treated as proof that a deployed environment is secure. A parser-backed implementation is a planned improvement.
