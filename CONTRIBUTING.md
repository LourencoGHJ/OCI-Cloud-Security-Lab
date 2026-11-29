# Contributing to Cloud CI

## Development setup

- Python 3.11 or newer
- Git
- No cloud account or paid service is required for local development

```bash
python -m venv .venv
python -m pip install -e ".[dev]"
pytest
ruff check src tests
```

## Engineering requirements

1. Keep scanner behavior deterministic and offline by default.
2. Do not silently discard input or parsing errors.
3. Do not claim semantic coverage that the implementation does not provide.
4. Add tests for secure, vulnerable, and boundary configurations.
5. Give each security rule a stable ID, severity, evidence, and remediation.
6. Escape untrusted content in generated reports.
7. Document limitations and compatibility changes.

## Pull requests

Include the problem, design decision, tests executed, known limitations, and
representative CLI output. Never include cloud credentials, tokens, private keys,
or real customer infrastructure data.
