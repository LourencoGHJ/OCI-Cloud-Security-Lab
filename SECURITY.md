# Security policy

## Reporting a vulnerability

Please do not publish exploitable details in a public issue. Use GitHub's private
vulnerability reporting feature for this repository when it is enabled. If private
reporting is unavailable, contact the repository maintainer through a private
channel before public disclosure.

## Scope

Cloud CI is an offline static-analysis tool. It does not connect to cloud accounts,
deploy resources, collect credentials, or modify infrastructure.

## Safe use

- Run the scanner against source code you are authorized to inspect.
- Treat findings as indicators requiring human review.
- Do not interpret a clean scan as proof of security.
- Do not place secrets or sensitive infrastructure details in public fixtures.
