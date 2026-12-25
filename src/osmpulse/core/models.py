from dataclasses import asdict, dataclass, field
from typing import Any, Literal

CheckStatus = Literal["confirmed", "observed", "not_evaluated", "unknown", "not_applicable"]


@dataclass
class Finding:
    check: str
    severity: str
    title: str
    detail: str
    recommendation: str
    status: CheckStatus
    confidence: Literal["high", "medium", "low"]
    evidence: dict[str, Any] = field(default_factory=dict)
    points: int = 0


@dataclass
class ScanReport:
    target: str
    scanned_at: str
    schema_version: str = "2.0"
    risk_score: int = 0
    risk_level: str = "Unknown"
    dns: dict[str, Any] = field(default_factory=dict)
    tls: dict[str, Any] = field(default_factory=lambda: {"status": "not_evaluated"})
    http: dict[str, Any] = field(default_factory=lambda: {"status": "not_evaluated"})
    virustotal: dict[str, Any] = field(default_factory=lambda: {"status": "not_evaluated"})
    checks: dict[str, CheckStatus] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    splunk_queries: dict[str, str | None] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
