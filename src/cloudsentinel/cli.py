"""Command-line entry point for CloudSentinel."""

import argparse
import json
from pathlib import Path
import sys

from clouds​​entinel.scanner import scan_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cloudsentinel",
        description="Offline Infrastructure-as-Code security scanner.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser("scan", help="Scan Terraform files.")
    scan_parser.add_argument("path", type=Path, help="Directory containing Terraform files.")
    scan_parser.add_argument("--format", choices=("json", "text"), default="text")
    scan_parser.add_argument(
        "--fail-on",
        choices=("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "NEVER"),
        default="HIGH",
        help="Exit with code 1 when a finding at or above this severity exists.",
    )
    return parser


def main() -> int:
    args = build_parser().parse_args()
    if args.command == "scan":
        try:
            findings = scan_path(args.path)
        except (FileNotFoundError, NotADirectoryError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        if args.format == "json":
            print(json.dumps([item.to_dict() for item in findings], indent=2))
        elif findings:
            for finding in findings:
                print(f"[{finding.severity.value}] {finding.rule_id} "
                      f"{finding.resource} — {finding.title}")
                print(f"  File: {finding.file_path}")
                print(f"  {finding.message}")
                print(f"  Fix: {finding.remediation}")
        else:
            print("CloudSentinel: no findings.")

        order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
        threshold = args.fail_on
        if threshold != "NEVER":
            limit = order.index(threshold)
            if any(order.index(item.severity.value) <= limit for item in findings):
                return 1
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
