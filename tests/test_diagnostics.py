from pathlib import Path

from cloud_ci.scanner import scan_project


def test_reports_unclosed_resource_block(tmp_path: Path):
    source = tmp_path / "broken.tf"
    source.write_text(
        'resource "aws_s3_bucket" "broken" {\n  acl = "public-read"\n',
        encoding="utf-8",
    )

    result = scan_project(tmp_path)

    assert not result.successful
    assert result.findings == ()
    assert result.diagnostics[0].code == "CCE-HCL-001"
    assert result.diagnostics[0].file_path == str(source)


def test_reports_invalid_hcl_assignment(tmp_path: Path):
    source = tmp_path / "invalid.tf"
    source.write_text(
        'resource "aws_s3_bucket" "broken" {\n  acl =\n}\n',
        encoding="utf-8",
    )

    result = scan_project(tmp_path)

    assert not result.successful
    assert result.findings == ()
    assert result.diagnostics[0].code == "CCE-HCL-002"
    assert "Invalid Terraform/HCL syntax" in result.diagnostics[0].message


def test_scan_result_reports_scanned_files(tmp_path: Path):
    source = tmp_path / "main.tf"
    source.write_text(
        'resource "aws_db_instance" "private" {\n'
        '  publicly_accessible = false\n}\n',
        encoding="utf-8",
    )

    result = scan_project(tmp_path)

    assert result.successful
    assert result.scanned_files == (str(source),)
    assert result.findings == ()


def test_scan_project_rejects_missing_path(tmp_path: Path):
    missing = tmp_path / "missing"
    try:
        scan_project(missing)
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Expected FileNotFoundError")
