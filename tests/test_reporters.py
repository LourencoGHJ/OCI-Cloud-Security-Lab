import json
from pathlib import Path

from cloud_ci.models import Finding, ScanResult, Severity
from cloud_ci.reporters import render_html, render_json, render_sarif, write_report


def sample_result() -> ScanResult:
    finding = Finding(
        rule_id="CS-AWS-001",
        title="Open ingress",
        severity=Severity.HIGH,
        message="Public SSH access",
        file_path="network.tf",
        resource="aws_security_group.web",
        remediation="Restrict the source range.",
        line=4,
        evidence='cidr_blocks = ["0.0.0.0/0"]',
    )
    return ScanResult((finding,), (), ("network.tf",))


def test_json_report_contains_summary_and_evidence():
    payload = json.loads(render_json(sample_result()))
    assert payload["summary"]["findings"] == 1
    assert payload["findings"][0]["evidence"] == 'cidr_blocks = ["0.0.0.0/0"]'


def test_sarif_report_has_version_and_location():
    payload = json.loads(render_sarif(sample_result()))
    assert payload["version"] == "2.1.0"
    result = payload["runs"][0]["results"][0]
    assert result["ruleId"] == "CS-AWS-001"
    assert result["locations"][0]["physicalLocation"]["region"]["startLine"] == 4


def test_html_report_escapes_untrusted_content():
    result = sample_result()
    malicious = result.findings[0].__class__(
        **{**result.findings[0].to_dict(), "title": "<script>alert(1)</script>"}
    )
    safe_result = ScanResult((malicious,), (), result.scanned_files)
    html = render_html(safe_result)
    assert "<script>" not in html
    assert "&lt;script&gt;" in html


def test_write_report_creates_parent_directories(tmp_path: Path):
    destination = tmp_path / "reports" / "report.html"
    write_report("ok", destination)
    assert destination.read_text(encoding="utf-8") == "ok"
