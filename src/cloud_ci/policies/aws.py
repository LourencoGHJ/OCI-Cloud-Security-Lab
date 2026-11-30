"""AWS Terraform policies evaluated against parsed HCL attributes.

These checks intentionally distinguish literal values from expressions that cannot
be resolved without Terraform evaluation. They do not claim to evaluate variables,
module outputs, provider defaults, or deployed state.
"""

from pathlib import Path
from typing import Any

from cloud_ci.models import Finding, Severity


def _walk(value: Any):
    """Yield every nested mapping in a parsed HCL value."""
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from _walk(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk(child)


def _line_for(source: str, evidence: str) -> int | None:
    for number, line in enumerate(source.splitlines(), start=1):
        if evidence and evidence in line:
            return number
    return None


def _finding(
    rule_id: str,
    title: str,
    severity: Severity,
    message: str,
    remediation: str,
    path: Path,
    address: str,
    source: str,
    evidence: str,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=title,
        severity=severity,
        message=message,
        file_path=str(path),
        resource=address,
        remediation=remediation,
        line=_line_for(source, evidence),
        evidence=evidence,
    )


def scan_aws_document(document: dict[str, Any], source: str, path: Path) -> list[Finding]:
    """Evaluate AWS policies using parsed resource attributes and nested blocks."""
    findings: list[Finding] = []
    for resource_group in document.get("resource", []):
        if not isinstance(resource_group, dict):
            continue
        for resource_type, named_resources in resource_group.items():
            if not isinstance(named_resources, dict):
                continue
            for resource_name, attributes in named_resources.items():
                if not isinstance(attributes, dict):
                    continue
                address = f"{resource_type}.{resource_name}"
                if resource_type == "aws_security_group":
                    for block in _walk(attributes):
                        for key, cidrs in block.items():
                            if key not in {"cidr_blocks", "ipv6_cidr_blocks"}:
                                continue
                            if not isinstance(cidrs, list):
                                continue
                            public_cidrs = {"0.0.0.0/0", "::/0"}.intersection(
                                item for item in cidrs if isinstance(item, str)
                            )
                            for cidr in sorted(public_cidrs):
                                evidence = f'{key} = ["{cidr}"]'
                                findings.append(_finding(
                                    "CS-AWS-001",
                                    "Unrestricted public network range",
                                    Severity.HIGH,
                                    f"{address} permits traffic from or to {cidr}.",
                                    "Restrict the CIDR range to trusted networks and limit exposed "
                                    "ports and protocols.",
                                    path, address, source, evidence,
                                ))
                elif resource_type == "aws_s3_bucket":
                    acl = attributes.get("acl")
                    if acl in {"public-read", "public-read-write"}:
                        evidence = f'acl = "{acl}"'
                        findings.append(_finding(
                            "CS-AWS-002", "Public S3 bucket ACL", Severity.CRITICAL,
                            f"{address} configures a public ACL.",
                            "Remove public ACLs and enforce S3 Block Public Access. Use narrowly "
                            "scoped IAM policies.",
                            path, address, source, evidence,
                        ))
                elif resource_type == "aws_db_instance":
                    if attributes.get("publicly_accessible") is True:
                        evidence = "publicly_accessible = true"
                        findings.append(_finding(
                            "CS-AWS-003", "Publicly accessible database", Severity.HIGH,
                            f"{address} is configured as publicly accessible.",
                            "Set publicly_accessible = false and use private networking with "
                            "scoped security rules.",
                            path, address, source, evidence,
                        ))
                    if attributes.get("storage_encrypted") is False:
                        evidence = "storage_encrypted = false"
                        findings.append(_finding(
                            "CS-AWS-004", "RDS storage encryption disabled", Severity.HIGH,
                            f"{address} explicitly disables storage encryption.",
                            "Enable storage_encrypted and select an approved KMS key where required.",
                            path, address, source, evidence,
                        ))
                    if attributes.get("deletion_protection") is False:
                        evidence = "deletion_protection = false"
                        findings.append(_finding(
                            "CS-AWS-005", "RDS deletion protection disabled", Severity.MEDIUM,
                            f"{address} explicitly disables deletion protection.",
                            "Enable deletion protection for production databases and manage removal "
                            "through an approved change process.",
                            path, address, source, evidence,
                        ))
                elif resource_type == "aws_s3_bucket_versioning":
                    for block in _walk(attributes):
                        if block.get("status") == "Disabled":
                            evidence = 'status = "Disabled"'
                            findings.append(_finding(
                                "CS-AWS-006", "S3 bucket versioning disabled", Severity.MEDIUM,
                                f"{address} explicitly disables object versioning.",
                                "Enable versioning for buckets that require recovery from accidental "
                                "deletion or overwrite.",
                                path, address, source, evidence,
                            ))
                elif resource_type == "aws_s3_bucket_public_access_block":
                    public_flags = (
                        "block_public_acls",
                        "block_public_policy",
                        "ignore_public_acls",
                        "restrict_public_buckets",
                    )
                    for flag in public_flags:
                        if attributes.get(flag) is False:
                            evidence = f"{flag} = false"
                            findings.append(_finding(
                                "CS-AWS-007", "S3 Block Public Access control disabled",
                                Severity.HIGH,
                                f"{address} explicitly disables {flag}.",
                                "Enable all S3 Block Public Access controls unless a documented "
                                "exception has been approved.",
                                path, address, source, evidence,
                            ))
    return findings
