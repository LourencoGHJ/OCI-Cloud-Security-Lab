# Engineering roadmap

This roadmap separates implemented behavior from planned work.

## Implemented in the current foundation

- Offline discovery of Terraform files.
- HCL2 syntax validation through the MIT-licensed `python-hcl2` parser.
- Explicit diagnostics for unreadable files, unclosed resource blocks, and malformed HCL.
- Three narrow AWS source-pattern checks.
- Normalized findings with evidence and source location.
- Text, JSON, SARIF 2.1.0, and self-contained HTML reports.
- Configurable severity threshold for the CLI exit code.
- Automated pytest and Ruff checks through GitHub Actions.

## Next engineering milestones

1. Move policy evaluation from source-pattern matching to parsed HCL resource attributes.
2. Improve nested-block and expression handling, including explicit unsupported-expression diagnostics.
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
