from pathlib import Path

from cloud_ci.cli import main


def test_cli_returns_one_for_high_finding(tmp_path: Path, monkeypatch):
    (tmp_path / "main.tf").write_text(
        'resource "aws_db_instance" "main" {\n'
        '  publicly_accessible = true\n'
        '}\n',
        encoding="utf-8",
    )
    monkeypatch.setattr("sys.argv", ["cloud-ci", "scan", str(tmp_path)])

    assert main() == 1


def test_cli_never_threshold_does_not_fail_on_findings(tmp_path: Path, monkeypatch):
    (tmp_path / "main.tf").write_text(
        'resource "aws_db_instance" "main" {\n'
        '  publicly_accessible = true\n'
        '}\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(
        "sys.argv", ["cloud-ci", "scan", str(tmp_path), "--fail-on", "NEVER"]
    )

    assert main() == 0


def test_cli_returns_two_for_invalid_directory(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(
        "sys.argv", ["cloud-ci", "scan", str(tmp_path / "missing")]
    )

    assert main() == 2
