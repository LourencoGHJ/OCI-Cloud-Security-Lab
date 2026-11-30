from pathlib import Path

from cloud_ci.scanner import scan_path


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


def test_braces_inside_comments_and_strings_do_not_close_resource(tmp_path: Path):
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
        '/* resource "aws_security_group" "hidden" {\n'
        '  ingress { cidr_blocks = ["0.0.0.0/0"] }\n'
        '} */\n',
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
    assert findings[0].evidence == 'ipv6_cidr_blocks = ["::/0"]'
