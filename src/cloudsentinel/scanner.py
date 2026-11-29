"""Initial offline Terraform security checks.

The first version deliberately uses conservative, transparent checks. It is not a
complete HCL semantic analyzer and does not replace provider-native validation.
"""

from pathlib import Path
import re

from clouds​​entinel.models import Finding, Severity

_RESOURCE_RE = re.compile(
    r'resource\s+"(?P<type>[^"]+)"\s+"(?P<name>[^"]+)"\s*\{',
    re.MULTILINE,
)


def _blocks(text: str):
    """Yield resource type, name and a brace-balanced resource body.

    This small extractor is suitable for the controlled fixtures in this project.
    Full HCL parsing will replace it before broad real-world support is claimed.
    """
    for match in _RESOURCE_RE.finditer(text):
        start = match.end()
        depth = 1
        index = start
        while index < len(text) and depth:
            if text[index] == "{":
                depth += 1
            elif text[index] == "}":
                depth -= 1
            index += 1
        yield match.group("type"), match.group("name"), text[start:index - 1]


def scan_terraform_file(path: Path) -> list[Finding]:
    """Inspect one Terraform file and return findings."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return []

    findings: list[Finding] = []
    for resource_type, resource_name, body in _blocks(text):
        address = f"{resource_type}.{resource_name}"

        if resource_type == "aws_security_group" and re.search(
            r'cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0/0"\s*\]', body
        ):
            findings.append(Finding(
                rule_id="CS-AWS-001",
                title="Unrestricted IPv4 ingress or egress range",
                severity=Severity.HIGH,
                message=f"{address} contains a rule using 0.0.0.0/0. Review whether global access is required.",
                file_path=str(path),
                resource=address,
                remediation="Restrict the CIDR range to trusted source or destination networks and "
                            "limit exposed ports and protocols.",
            ))

        if resource_type == "aws_s3_bucket" and re.search(
            r'acl\s*=\s*"public-read(-write)?"', body
        ):
            findings.append(Finding(
                rule_id="CS-AWS-002",
                title="Public S3 bucket ACL",
                severity=Severity.CRITICAL,
                message=f"{address} configures a public ACL.",
                file_path=str(path),
                resource=address,
                remediation="Remove public ACLs and enforce S3 Block Public Access. "
                            "Grant access through narrowly scoped IAM policies.",
            ))

        if resource_type == "aws_db_instance" and re.search(
            r'publicly_accessible\s*=\s*true', body
        ):
            findings.append(Finding(
                rule_id="CS-AWS-003",
                title="Publicly accessible database",
                severity=Severity.HIGH,
                message=f"{address} is configured as publicly accessible.",
                file_path=str(path),
                resource=address,
                remediation="Set publicly_accessible = false and access the database through "
                            "private networking and tightly scoped security rules.",
            ))

    return findings


def scan_path(root: Path) -> list[Finding]:
    """Recursively scan Terraform files under a directory."""
    if not root.exists():
        raise FileNotFoundError(f"Path does not exist: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Expected a directory: {root}")

    findings: list[Finding] = []
    for path in sorted(root.rglob("*.tf")):
        findings.extend(scan_terraform_file(path))
    return findings
