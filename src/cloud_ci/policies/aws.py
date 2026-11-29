"""AWS source-level security policies supported by the current MVP."""

import re
from pathlib import Path

from cloud_ci.models import Finding, Severity


def scan_aws_resource(
    resource_type: str, resource_name: str, body: str,
    path: Path, resource_body_offset: int,
) -> list[Finding]:
    """Evaluate the supported AWS rules for one extracted resource."""
    address = f"{resource_type}.{resource_name}"
    rules = {
        "aws_security_group": (
            r'(?:cidr_blocks\s*=\s*\[[^]]*"0\.0\.0\.0/0"[^]]*\]|ipv6_cidr_blocks\s*=\s*\[[^]]*"::/0"[^]]*\])',
            "CS-AWS-001", "Unrestricted public network range", Severity.HIGH,
            f"{address} contains a rule allowing traffic from or to a public CIDR range.",
            "Restrict the CIDR range to trusted networks and limit exposed ports and protocols.",
        ),
        "aws_s3_bucket": (
            r'acl\s*=\s*"(?:public-read|public-read-write)"',
            "CS-AWS-002", "Public S3 bucket ACL", Severity.CRITICAL,
            f"{address} configures a public ACL.",
            "Remove public ACLs and enforce S3 Block Public Access. Use narrowly scoped IAM policies.",
        ),
        "aws_db_instance": (
            r'publicly_accessible\s*=\s*true\b',
            "CS-AWS-003", "Publicly accessible database", Severity.HIGH,
            f"{address} is configured as publicly accessible.",
            "Set publicly_accessible = false and use private networking with scoped security rules.",
        ),
    }
    rule = rules.get(resource_type)
    if rule is None:
        return []
    pattern, rule_id, title, severity, message, remediation = rule
    findings = []
    for match in re.finditer(pattern, body):
        absolute_offset = resource_body_offset + match.start()
        line = path.read_text(encoding="utf-8")[:absolute_offset].count("\n") + 1
        findings.append(Finding(
            rule_id=rule_id, title=title, severity=severity, message=message,
            file_path=str(path), resource=address, remediation=remediation,
            line=line, evidence=match.group(0).strip(),
        ))
    return findings
