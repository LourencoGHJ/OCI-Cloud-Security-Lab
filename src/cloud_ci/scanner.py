"""Offline Terraform security scanner with HCL2 parsing and diagnostics."""

from pathlib import Path

import hcl2

from cloud_ci.models import Diagnostic, ScanResult
from cloud_ci.policies.aws import scan_aws_document


def _has_unclosed_block(text: str) -> bool:
    """Detect an unclosed structural block while ignoring comments and quoted strings."""
    depth = 0
    quote = None
    escaped = False
    line_comment = False
    block_comment = False
    index = 0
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
        elif char == "#":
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
            if depth < 0:
                return False
        index += 1
    return depth > 0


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
        if _has_unclosed_block(text):
            diagnostics.append(Diagnostic(
                code="CCE-HCL-001",
                message="Invalid Terraform/HCL syntax: unclosed block or object.",
                file_path=str(path),
            ))
            continue
        try:
            document = hcl2.loads(text)
        except Exception as exc:  # Parser exception types vary between Lark releases.
            first_line = str(exc).splitlines()[0][:300] or exc.__class__.__name__
            diagnostics.append(Diagnostic(
                code="CCE-HCL-002",
                message=f"Invalid Terraform/HCL syntax: {first_line}",
                file_path=str(path),
            ))
            continue
        findings.extend(scan_aws_document(document, text, path))
    return ScanResult(tuple(findings), tuple(diagnostics), tuple(scanned))


def scan_path(root: Path):
    """Backward-compatible helper returning findings only."""
    return list(scan_project(root).findings)