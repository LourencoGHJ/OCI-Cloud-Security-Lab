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
