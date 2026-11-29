# Engineering roadmap

This roadmap separates implemented behavior from planned work.

## Implemented in the current foundation

- Offline discovery of Terraform files.
- Three narrow AWS source-pattern checks.
- Normalized findings with evidence and source location.
- Explicit diagnostics for unreadable files and unclosed resource blocks.
- Text, JSON, SARIF 2.1.0, and self-contained HTML reports.
- Configurable severity threshold for the CLI exit code.

## Next engineering milestones

1. Adopt a maintained HCL parser and validate its data model with representative
   Terraform fixtures before claiming semantic parsing.
2. Improve nested-block and expression handling, including explicit unsupported
   syntax diagnostics.
3. Expand AWS policies with secure/vulnerable fixtures and regression tests.
4. Add CI examples for pull-request scanning and SARIF upload.
5. Add OCI policies only after the policy interface and AWS coverage are stable.
6. Add Azure support as a separate provider package.
7. Publish a tagged release only after CI and installation workflows are verified.

## Non-goals for the initial release

- Live cloud account scanning.
- Automatic infrastructure remediation.
- Credential collection.
- Paid APIs, hosted services, or required cloud resources.
