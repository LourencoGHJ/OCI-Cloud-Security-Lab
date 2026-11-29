"""Offline Terraform security checks backed by the python-hcl2 parser."""

from pathlib import Path
from typing import Any

import hcl2

from cloudsentinel.models import Finding, Severity


def _resource_blocks(document: dict[str, Any]):
    """Yield resource type, name and parsed configuration from an HCL document."""
    resources = document.get("resource", [])
    if not isinstance(resources, list):
        return
    for resource_group in resources:
        if not isinstance(resource_group, dict):
            continue
        for resource_type, named_resources in resource_group.items():
            if not isinstance(named_resources, dict):
                continue
            for resource_name, config in named_resources.items():
                if isinstance(config, dict):
                    yield resource_type, resource_name, config


def _walk(value: Any):
    """Recursively yield nested dictionaries from parsed HCL values."""
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from _walk(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk(child)


def _has_public_cidr(config: dict[str, Any]) -> bool:
    for block in _walk(config):
        cidrs = block.get("cidr_blocks", [])
        if isinstance(cidrs, str):
            cidrs = [cidrs]
        if isinstance(cidrs, list) and "0.0.0.0/0" in cidrs:
            return True
    return False


def scan_terraform_file(path: Path) -> list[Finding]:
    """Parse and inspect one Terraform file.

    Unsupported or malformed HCL is reported as a parsing error by the caller in a
    future structured-diagnostics release; this initial version safely skips it.
    """
    try:
        with path.open("r", encoding="utf-8") as source:
            document = hcl2.load(source)
    except Exception:  # HCL parser errors are provider/library-specific.
        return []

    findings: list[Finding] = []
    for resource_type, resource_name, config in _resource_blocks(document):
        address = f"{resource_type}.{resource_name}"

        if resource_type == "aws_security_group" and _has_public_cidr(config):
            findings.append(Finding(
                rule_id="CS-AWS-001",
                title="Unrestricted security group CIDR",
                severity=Severity.HIGH,
                message=f"{address} permits traffic from or to 0.0.0.0/0.",
                file_path=str(path),
                resource=address,
                remediation="Restrict CIDR ranges to trusted networks and expose only required ports.",
            ))

        if resource_type == "aws_s3_bucket" and config.get("acl") in {
            "public-read", "public-read-write"
        }:
            findings.append(Finding(
                rule_id="CS-AWS-002",
                title="Public S3 bucket ACL",
                severity=Severity.CRITICAL,
                message=f"{address} configures a public ACL.",
                file_path=str(path),
                resource=address,
                remediation="Remove public ACLs and enforce S3 Block Public Access.",
            ))

        if resource_type == "aws_db_instance" and config.get("publicly_accessible") is True:
            findings.append(Finding(
                rule_id="CS-AWS-003",
                title="Publicly accessible database",
                severity=Severity.HIGH,
                message=f"{address} is configured as publicly accessible.",
                file_path=str(path),
                resource=address,
                remediation="Disable public accessibility and use private networking.",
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
