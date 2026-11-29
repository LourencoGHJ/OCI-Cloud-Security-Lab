"""Command-line entry point for Cloud CI."""

import sys
from pathlib import Path
import argparse

from cloud_ci.reporters import render_html, render_json, render_sarif, write_report
from cloud_ci.scanner import scan_project

_SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cloud-ci",
        description="Offline Infrastructure-as-Code security scanner.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    scan_parser = subparsers.add_parser("scan", help="Scan Terraform files.")
    scan_parser.add_argument("path", type=Path, help="Directory containing Terraform files.")
    scan_parser.add_argument(
        "--format", choices=("text", "json", "sarif", "html"), default="text"
    )
    scan_parser.add_argument("--output", type=Path, help="Write report to this file.")
    scan_parser.add_argument(
        "--fail-on", choices=(*_SEVERITY_ORDER, "NEVER"), default="HIGH",
        help="Exit 1 when a finding at or above this severity exists.",
    )
    return parser


def main() -> int:
    args = build_parser().parse_args()
    if args.command != "scan":
        return 2
    try:
        result = scan_project(args.path)
    except (FileNotFoundError, NotADirectoryError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        output = render_json(result)
    elif args.format == "sarif":
        output = render_sarif(result)
    elif args.format == "html":
        output = render_html(result)
    else:
        lines = [
            (
                f"Cloud CI: scanned {len(result.scanned_files)} Terraform file(s); "
                f"{len(result.findings)} finding(s); {len(result.diagnostics)} diagnostic(s)."
            )
        ]
        ]
        for item in result.findings:
            location = f"{item.file_path}:{item.line}" if item.line else item.file_path
            lines.extend([
                f"[{item.severity.value}] {item.rule_id} {item.resource} — {item.title}",
                f"  Location: {location}",
                f"  Evidence: {item.evidence or 'Not available'}",
                f"  {item.message}",
                f"  Fix: {item.remediation}",
            ])
        for item in result.diagnostics:
            lines.append(f"[{item.severity}] {item.code} {item.file_path}: {item.message}")
        if not result.findings and not result.diagnostics:
            lines.append("No findings detected by the enabled checks.")
        output = "\n".join(lines)

    if args.output:
        try:
            write_report(output, args.output)
        except OSError as exc:
            print(f"error: unable to write report: {exc}", file=sys.stderr)
            return 2
        print(f"Report written to {args.output}")
    else:
        print(output)

    if result.diagnostics:
        return 2
    if args.fail_on != "NEVER":
        threshold = _SEVERITY_ORDER.index(args.fail_on)
        if any(_SEVERITY_ORDER.index(item.severity.value) <= threshold
               for item in result.findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
