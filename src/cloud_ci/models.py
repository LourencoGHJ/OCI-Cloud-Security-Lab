"""Core data models used by the Cloud CI scanner."""

from dataclasses import asdict, dataclass
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    """Normalized finding severity."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


@dataclass(frozen=True, slots=True)
class Finding:
    """A single, explainable security finding."""

    rule_id: str
    title: str
    severity: Severity
    message: str
    file_path: str
    resource: str
    remediation: str
    line: int | None = None
    evidence: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation."""
        payload = asdict(self)
        payload["severity"] = self.severity.value
        return payload


@dataclass(frozen=True, slots=True)
class Diagnostic:
    """An issue that prevented complete or reliable analysis of an input."""

    code: str
    message: str
    file_path: str
    severity: str = "ERROR"

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class ScanResult:
    """Complete result, including findings and analysis diagnostics."""

    findings: tuple[Finding, ...]
    diagnostics: tuple[Diagnostic, ...]
    scanned_files: tuple[str, ...]

    @property
    def successful(self) -> bool:
        """Whether every discovered file was processed without diagnostics."""
        return not self.diagnostics

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": {
                "scanned_files": len(self.scanned_files),
                "findings": len(self.findings),
                "diagnostics": len(self.diagnostics),
                "successful": self.successful,
            },
            "findings": [item.to_dict() for item in self.findings],
            "diagnostics": [item.to_dict() for item in self.diagnostics],
        }
