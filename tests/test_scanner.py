from pathlib import Path

from clouds​​entinel.scanner import scan_path


def test_detects_public_s3_acl(tmp_path: Path):
    (tmp_path / "main.tf").write_text(
        'resource "aws_s3_bucket" "documents" {\n  acl = "public-read"\n}\n',
        encoding="utf-8",
    )
    findings = scan_path(tmp_path)
    assert [item.rule_id for item in findings] == ["CS-AWS-002"]
    assert findings[0].severity.value == "CRITICAL"


def test_detects_public_database(tmp_path: Path):
    (tmp_path / "database.tf").write_text(
        'resource "aws_db_instance" "main" {\n  publicly_accessible = true\n}\n',
        encoding="utf-8",
    )
    findings = scan_path(tmp_path)
    assert "CS-AWS-003" in [item.rule_id for item in findings]


def test_detects_open_security_group_cidr(tmp_path: Path):
    (tmp_path / "network.tf").write_text(
        'resource "aws_security_group" "web" {\n'
        '  ingress {\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n',
        encoding="utf-8",
    )
    findings = scan_path(tmp_path)
    assert "CS-AWS-001" in [item.rule_id for item in findings]


def test_secure_fixture_has_no_findings(tmp_path: Path):
    (tmp_path / "main.tf").write_text(
        'resource "aws_db_instance" "private" {\n'
        '  publicly_accessible = false\n}\n',
        encoding="utf-8",
    )
    assert scan_path(tmp_path) == []


def test_scans_nested_terraform_files(tmp_path: Path):
    nested = tmp_path / "modules" / "network"
    nested.mkdir(parents=True)
    (nested / "main.tf").write_text(
        'resource "aws_security_group" "open" {\n'
        '  ingress { cidr_blocks = ["0.0.0.0/0"] }\n}\n',
        encoding="utf-8",
    )
    assert len(scan_path(tmp_path)) == 1


def test_ignores_non_terraform_files(tmp_path: Path):
    (tmp_path / "notes.txt").write_text("public-read", encoding="utf-8")
    assert scan_path(tmp_path) == []
