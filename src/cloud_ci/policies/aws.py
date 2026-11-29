"""AWS source-level security policies supported by the current MVP."""

import re
from pathlib import Path
from typing import Callable

from cloud_ci.models import Finding, Severity

Matcher = Callable[[str], re.Match[str] | None]


def _make_finding(
    *, rule_id: str, title: str, severity: Severity, message: str,
    path: Path, resource: str, remediation: str, body: str,
    resource_offset: int, match: re.Match[str],
) -> Finding:
    absolute_offset = resource_offset + match.start()
    line = body.count("\n", 0, match.start()) + 1
    # Resource body begins immediately after the opening brace.
    line += body[:0].count("\n")
    return Finding(
        rule_id=rule_id,
        title=title,
        severity=severity,
        message=message,
        file_path=str(path),
        resource=resource,
        remediation=remediation,
        line=absolute_offset_line(path, absolute_offset),
        evidence=match.group(0).strip(),
    )


def absolute_offset_line(path: Path, offset: int) -> int:
    """Resolve a character offset to its 1-based source line."""
    # The source is read again here to keep the policy API simple and deterministic.
    return path.read_text(encoding="utf-8")[:offset].count("\n") + 1


def scan_aws_resource(
    resource_type: str, resource_name: str, body: str,
    path: Path, resource_body_offset: int,
) -> list[Finding]:
    """Evaluate the supported AWS rules for one extracted resource."""
    address = f"{resource_type}.{resource_name}"
    findings: list[Finding] = []
    rules = {
        "aws_security_group": (
            re.compile(r'cidr_blocks\s*=\s*\[[^]]*"0\.0\.0\.0/0"[^]]*\]'),
            "CS-AWS-001", "Unrestricted IPv4 network range", Severity.HIGH,
            f"{address} contains a rule using 0.0.0.0/0.",
            "Restrict the CIDR range to trusted networks and limit exposed ports and protocols.",
        ),
        "aws_s3_bucket": (
            re.compile(r'acl\s*=\s*"(?:public-read|public-read-write)"'),
            "CS-AWS-002", "Public S3 bucket ACL", Severity.CRITICAL,
            f"{address} configures a public ACL.",
            "Remove public ACLs and enforce S3 Block Public Access. Use narrowly scoped IAM policies.",
        ),
        "aws_db_instance": (
            re.compile(r'publicly_accessible\s*=\s*true\b'),
            "CS-AWS-003", "Publicly accessible database", Severity.HIGH,
            f"{address} is configured as publicly accessible.",
            "Set publicly_accessible = false and use private networking with scoped security rules.",
        ),
    }
    rule = rules.get(resource_type)
    if rule is None:
        return findings
    pattern, rule_id, title, severity, message, remediation = rule
    for match in pattern.finditer(body):
        absolute_offset = resource_body_offset + match.start()
        line = path.read_text(encoding="utf-8")[:absolute_offset].count("\n") + 1
        findings.append(Finding(
            rule_id=rule_id, title=title, severity=severity, message=message,
            file_path=str(path), resource=address, remediation=remediation,
            line=line, evidence=match.group(0).strip(),
        ))
    return findings
