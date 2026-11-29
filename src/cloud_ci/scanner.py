"""Offline Terraform security checks.

The scanner currently applies conservative source-level checks to a deliberately
limited set of Terraform resource attributes. It does not claim full HCL semantics.
"""

from pathlib import Path
import re

from cloud_ci.models import Diagnostic, Finding, ScanResult, Severity

_RESOURCE_RE = re.compile(
    r'resource\s+"(?P<type>[^"]+)"\s+"(?P<name>[^"]+)"\s*\{',
    re.MULTILINE,
)


def _matching_brace(text: str, opening: int) -> int | None:
    """Find a matching closing brace while ignoring comments and quoted strings."""
    depth = 1
    index = opening + 1
    quote: str | None = None
    escaped = False
    line_comment = False
    block_comment = False

    while index < len(text):
        char = text[index]
        nxt = text[index + 1] if index + 1 < len(text) else ""

        if line_comment:
            if char == "\n":
                line_comment = False
        elif block_comment:
            if char == "*" and nxt == "/":
                block_comment = False
                index += 1
        elif quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
        elif char == "/" and nxt == "/":
            line_comment = True
            index += 1
        elif char == "#" :
            line_comment = True
        elif char == "/" and nxt == "*":
            block_comment = True
            index += 1
        elif char in ('"', "'"):
            quote = char
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return index
        index += 1
    return None


def _resources(text: str):
    """Yield resource metadata and bodies; malformed resource blocks are reported."""
    for match in _RESOURCE_RE.finditer(text):
        opening = match.end() - 1
        closing = _matching_brace(text, opening)
        if closing is None:
            line = text.count("\n", 0, match.start()) + 1
            yield match.group("type"), match.group("name"), "", line, False
            continue
        line = text.count("\n", 0, match.start()) + 1
        yield (
            match.group("type"),
            match.group("name"),
            text[opening + 1:closing],
            line,
            True,
        )


def _finding(
    rule_id: str, title: str, severity: Severity, message: str,
    path: Path, resource: str, remediation: str, line: int, evidence: str,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=title,
        severity=severity,
        message=message,
        file_path=str(path),
        resource=resource,
        remediation=remediation,
        line=line,
        evidence=evidence.strip(),
    )


def scan_terraform_file(path: Path) -> list[Finding]:
    """Inspect one Terraform file. Read errors are raised to the project scanner."""
    text = path.read_text(encoding="utf-8")
    findings: list[Finding] = []

    for resource_type, resource_name, body, resource_line, valid in _resources(text):
        if not valid:
            continue
        address = f"{resource_type}.{resource_name}"

        if resource_type == "aws_security_group":
            match = re.search(r'cidr_blocks\s*=\s*\[[^]]*"0\.0\.0\.0/0"[^]]*\]', body)
            if match:
                findings.append(_finding(
                    "CS-AWS-001", "Unrestricted IPv4 network range", Severity.HIGH,
                    f"{address} contains a rule using 0.0.0.0/0.", path, address,
                    "Restrict the CIDR range to trusted networks and limit exposed ports and protocols.",
                    resource_line, match.group(0),
                ))

        if resource_type == "aws_s3_bucket":
            match = re.search(r'acl\s*=\s*"(?:public-read|public-read-write)"', body)
            if match:
                findings.append(_finding(
                    "CS-AWS-002", "Public S3 bucket ACL", Severity.CRITICAL,
                    f"{address} configures a public ACL.", path, address,
                    "Remove public ACLs and enforce S3 Block Public Access. Use narrowly scoped IAM policies.",
                    resource_line, match.group(0),
                ))

        if resource_type == "aws_db_instance":
            match = re.search(r'publicly_accessible\s*=\s*true\b', body)
            if match:
                findings.append(_finding(
                    "CS-AWS-003", "Publicly accessible database", Severity.HIGH,
                    f"{address} is configured as publicly accessible.", path, address,
                    "Set publicly_accessible = false and use private networking with scoped security rules.",
                    resource_line, match.group(0),
                ))

    return findings


def scan_project(root: Path) -> ScanResult:
    """Scan a directory and preserve diagnostics instead of silently ignoring errors."""
    if not root.exists():
        raise FileNotFoundError(f"Path does not exist: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Expected a directory: {root}")

    findings: list[Finding] = []
    diagnostics: list[Diagnostic] = []
    scanned: list[str] = []

    for path in sorted(root.rglob("*.tf")):
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            diagnostics.append(Diagnostic(
                code="CCE-IO-001",
                message=f"Unable to read Terraform file: {exc}",
                file_path=str(path),
            ))
            continue

        scanned.append(str(path))
        for resource_type, resource_name, _body, _line, valid in _resources(text):
            if not valid:
                diagnostics.append(Diagnostic(
                    code="CCE-HCL-001",
                    message=f"Unclosed resource block: {resource_type}.{resource_name}",
                    file_path=str(path),
                ))
        try:
            findings.extend(scan_terraform_file(path))
        except (OSError, UnicodeError) as exc:
            diagnostics.append(Diagnostic(
                code="CCE-IO-001", message=f"Unable to process file: {exc}",
                file_path=str(path),
            ))

    return ScanResult(tuple(findings), tuple(diagnostics), tuple(scanned))


def scan_path(root: Path) -> list[Finding]:
    """Backward-compatible helper returning findings only."""
    return list(scan_project(root).findings)
