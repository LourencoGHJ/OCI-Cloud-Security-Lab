from pathlib import Path

from cloud_ci.scanner import scan_project, scan_path


def test_finding_points_to_evidence_line_not_resource_line(tmp_path: Path):
    source = tmp_path / "main.tf"
    source.write_text(
        'resource "aws_db_instance" "main" {\n'
        '  identifier = "demo"\n'
        '  publicly_accessible = true\n'
        '}\n',
        encoding="utf-8",
    )
    findings = scan_path(tmp_path)
    assert len(findings) == 1
    assert findings[0].line == 3
    assert findings[0].evidence == "publicly_accessible = true"


def test_braces_inside_comments_and_strings_do_not_change_parse(tmp_path: Path):
    source = tmp_path / "main.tf"
    source.write_text(
        'resource "aws_db_instance" "main" {\n'
        '  identifier = "value-with-}-brace"\n'
        '  # } this is only a comment\n'
        '  publicly_accessible = true\n'
        '}\n',
        encoding="utf-8",
    )
    findings = scan_path(tmp_path)
    assert len(findings) == 1
    assert findings[0].line == 4


def test_ignores_resource_declarations_inside_comments(tmp_path: Path):
    source = tmp_path / "comment.tf"
    source.write_text(
        '# resource "aws_s3_bucket" "commented" { acl = "public-read" }\n'
        '// resource "aws_db_instance" "also_commented" { publicly_accessible = true }\n'
        '/* resource "aws_security_group" "hidden" { ingress { cidr_blocks = ["0.0.0.0/0"] } } */\n',
        encoding="utf-8",
    )
    assert scan_path(tmp_path) == []


def test_detects_public_ipv6_security_group_range(tmp_path: Path):
    source = tmp_path / "ipv6.tf"
    source.write_text(
        'resource "aws_security_group" "ipv6" {\n'
        '  ingress {\n'
        '    ipv6_cidr_blocks = ["::/0"]\n'
        '  }\n'
        '}\n',
        encoding="utf-8",
    )
    findings = scan_path(tmp_path)
    assert len(findings) == 1
    assert findings[0].rule_id == "CS-AWS-001"
    assert findings[0].line == 3


def test_detects_rds_encryption_and_deletion_protection(tmp_path: Path):
    source = tmp_path / "database.tf"
    source.write_text(
        'resource "aws_db_instance" "main" {\n'
        '  storage_encrypted = false\n'
        '  deletion_protection = false\n'
        '}\n',
        encoding="utf-8",
    )
    findings = scan_path(tmp_path)
    assert {item.rule_id for item in findings} == {"CS-AWS-004", "CS-AWS-005"}


def test_detects_s3_public_access_block_disabled(tmp_path: Path):
    source = tmp_path / "s3.tf"
    source.write_text(
        'resource "aws_s3_bucket_public_access_block" "main" {\n'
        '  bucket = "example"\n'
        '  block_public_acls = false\n'
        '  block_public_policy = true\n'
        '  ignore_public_acls = true\n'
        '  restrict_public_buckets = true\n'
        '}\n',
        encoding="utf-8",
    )
    findings = scan_path(tmp_path)
    assert len(findings) == 1
    assert findings[0].rule_id == "CS-AWS-007"


def test_does_not_flag_unresolved_expression_as_literal(tmp_path: Path):
    source = tmp_path / "db.tf"
    source.write_text(
        'variable "public_db" { default = true }\n'
        'resource "aws_db_instance" "main" {\n'
        '  publicly_accessible = var.public_db\n'
        '}\n',
        encoding="utf-8",
    )
    assert scan_path(tmp_path) == []


def test_reports_invalid_hcl(tmp_path: Path):
    source = tmp_path / "invalid.tf"
    source.write_text('resource "aws_s3_bucket" "bad" { acl = }\n', encoding="utf-8")
    result = scan_project(tmp_path)
    assert not result.successful
    assert result.findings == ()
    assert result.diagnostics[0].code == "CCE-HCL-002"
