"""Core data models used by the CloudSentinel policy engine."""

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

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation."""
        payload = asdict(self)
        payload["severity"] = self.severity.value
        return payload
