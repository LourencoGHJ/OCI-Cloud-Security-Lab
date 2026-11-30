"""Offline Terraform security scanner with HCL2 parsing and diagnostics."""

from pathlib import Path

import hcl2

from cloud_ci.models import Diagnostic, ScanResult
from cloud_ci.policies.aws import scan_aws_document


def _validate_hcl(text: str) -> str | None:
    """Return a parser error for invalid HCL, or None when syntax is valid."""
    try:
        hcl2.loads(text)
    except Exception as exc:  # Parser exception types vary between Lark releases.
        return str(exc).splitlines()[0][:300] or exc.__class__.__name__
    return None


def scan_project(root: Path) -> ScanResult:
    """Scan Terraform files and preserve diagnostics for incomplete analysis."""
    if not root.exists():
        raise FileNotFoundError(f"Path does not exist: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Expected a directory: {root}")

    findings = []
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
        try:
            document = hcl2.loads(text)
        except Exception as exc:
            first_line = str(exc).splitlines()[0][:300] or exc.__class__.__name__
            code = "CCE-HCL-001" if "Unexpected end-of-file" in str(exc) else "CCE-HCL-002"
            diagnostics.append(Diagnostic(
                code=code,
                message=f"Invalid Terraform/HCL syntax: {first_line}",
                file_path=str(path),
            ))
            continue
        findings.extend(scan_aws_document(document, text, path))
    return ScanResult(tuple(findings), tuple(diagnostics), tuple(scanned))


def scan_path(root: Path):
    """Backward-compatible helper returning findings only."""
    return list(scan_project(root).findings)
