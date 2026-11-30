"""Offline Terraform security checks with provider-specific policy modules."""

import re
from pathlib import Path

import hcl2

from cloud_ci.models import Diagnostic, Finding, ScanResult
from cloud_ci.policies.aws import scan_aws_resource

_RESOURCE_RE = re.compile(
    r'resource\s+"(?P<type>[^"]+)"\s+"(?P<name>[^"]+)"\s*\{',
    re.MULTILINE,
)


def _mask_comments(text: str) -> str:
    """Replace HCL comments with spaces while preserving offsets and line breaks."""
    chars = list(text)
    index = 0
    quote = None
    escaped = False
    while index < len(chars):
        char = chars[index]
        nxt = chars[index + 1] if index + 1 < len(chars) else ""
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            index += 1
            continue
        if char in ('"', "'"):
            quote = char
            index += 1
            continue
        if char == "# " or char == "#":
            while index < len(chars) and chars[index] != "\n":
                chars[index] = " "
                index += 1
            continue
        if char == "/" and nxt == "/":
            while index < len(chars) and chars[index] != "\n":
                chars[index] = " "
                index += 1
            continue
        if char == "/" and nxt == "*":
            chars[index] = " "
            chars[index + 1] = " "
            index += 2
            while index < len(chars):
                if chars[index] == "*" and index + 1 < len(chars) and chars[index + 1] == "/":
                    chars[index] = " "
                    chars[index + 1] = " "
                    index += 2
                    break
                if chars[index] != "\n":
                    chars[index] = " "
                index += 1
            continue
        index += 1
    return "".join(chars)


def _matching_brace(text: str, opening: int) -> int | None:
    """Find a matching closing brace while ignoring comments and quoted strings."""
    depth = 1
    index = opening + 1
    quote = None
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
            if depth == 0:
                return index
        index += 1
    return None


def _resources(text: str):
    """Yield resource type, name, body, resource line, body offset, and validity."""
    searchable = _mask_comments(text)
    for match in _RESOURCE_RE.finditer(searchable):
        opening = match.end() - 1
        closing = _matching_brace(text, opening)
        line = text.count("\n", 0, match.start()) + 1
        if closing is None:
            yield match.group("type"), match.group("name"), "", line, opening + 1, False
            continue
        yield (
            match.group("type"), match.group("name"),
            text[opening + 1:closing], line, opening + 1, True,
        )


def _validate_hcl(text: str) -> str | None:
    """Return a parser error for invalid HCL, or None when syntax is valid."""
    try:
        hcl2.loads(text)
    except Exception as exc:  # Parser exception types vary between Lark releases.
        return str(exc).splitlines()[0][:300] or exc.__class__.__name__
    return None


def scan_terraform_file(path: Path) -> list[Finding]:
    """Inspect one Terraform file using registered provider policy modules."""
    text = path.read_text(encoding="utf-8")
    findings: list[Finding] = []
    for resource_type, resource_name, body, _line, offset, valid in _resources(text):
        if valid:
            findings.extend(
                scan_aws_resource(resource_type, resource_name, body, path, offset)
            )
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
        resources = list(_resources(text))
        unclosed = [
            (resource_type, resource_name)
            for resource_type, resource_name, _body, _line, _offset, valid in resources
            if not valid
        ]
        if unclosed:
            for resource_type, resource_name in unclosed:
                diagnostics.append(Diagnostic(
                    code="CCE-HCL-001",
                    message=f"Unclosed resource block: {resource_type}.{resource_name}",
                    file_path=str(path),
                ))
            continue

        parser_error = _validate_hcl(text)
        if parser_error:
            diagnostics.append(Diagnostic(
                code="CCE-HCL-002",
                message=f"Invalid Terraform/HCL syntax: {parser_error}",
                file_path=str(path),
            ))
            continue

        try:
            findings.extend(scan_terraform_file(path))
        except (OSError, UnicodeError) as exc:
            diagnostics.append(Diagnostic(
                code="CCE-IO-001",
                message=f"Unable to process file: {exc}",
                file_path=str(path),
            ))
    return ScanResult(tuple(findings), tuple(diagnostics), tuple(scanned))


def scan_path(root: Path) -> list[Finding]:
    """Backward-compatible helper returning findings only."""
    return list(scan_project(root).findings)
