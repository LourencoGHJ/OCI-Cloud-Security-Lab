# ADR-0001: Offline-first security analysis

- **Status:** Accepted
- **Date:** 2026-11-29

## Context

The project must be useful without paid cloud subscriptions or exposing cloud credentials. It should also be testable by recruiters and contributors with a standard Python environment.

## Decision

Implement the first version as an offline Terraform static analyzer, with provider-specific example fixtures and CI validation. Live OCI integration is an optional later module, not a prerequisite for core functionality.

## Consequences

- Tests are deterministic and inexpensive.
- No cloud credentials are required for local development or CI.
- Initial findings are limited to what static source inspection can reliably detect.
- Provider-specific semantic coverage must be added incrementally and documented.
