"""Core data models for cyber-readiness audit findings and reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Severity levels ordered from lowest to highest impact."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        order = {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }
        return order[self]

    @property
    def penalty(self) -> int:
        penalties = {
            Severity.INFO: 0,
            Severity.LOW: 3,
            Severity.MEDIUM: 8,
            Severity.HIGH: 18,
            Severity.CRITICAL: 30,
        }
        return penalties[self]


@dataclass(frozen=True)
class RegulationRef:
    """Reference to an RUU KKS or UU PDP regulatory obligation."""

    framework: str  # e.g. "UU PDP" or "RUU KKS"
    article: str    # e.g. "Pasal 35" or "Ketahanan & Konfigurasi Aman"
    summary: str

    def format_short(self) -> str:
        return f"{self.framework} ({self.article})"


@dataclass(frozen=True)
class ControlDefinition:
    """Catalog entry describing a single compliance/security control."""

    control_id: str
    category: str  # "tls", "secrets", "incident"
    title: str
    description: str
    default_severity: Severity
    regulations: tuple[RegulationRef, ...]
    remediation: str


@dataclass
class Finding:
    """Single security/compliance issue or advisory discovered during an audit."""

    control_id: str
    category: str
    title: str
    severity: Severity
    description: str
    remediation: str
    regulations: list[RegulationRef] = field(default_factory=list)
    file_path: str | None = None
    line_number: int | None = None
    evidence: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass
class CategorySummary:
    """Aggregated result for one audit domain (tls, secrets, incident)."""

    category: str
    score: int
    status: str  # "pass", "warn", "fail"
    findings_count: int
    highest_severity: str | None
    scanned_items: int = 0
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AuditConfig:
    """Configuration options controlling an audit run."""

    target_path: str = "."
    checks: tuple[str, ...] = ("tls", "secrets", "incident")
    tls_targets: tuple[str, ...] = ()
    exclude_dirs: tuple[str, ...] = (
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".venv",
        "venv",
        "env",
        "node_modules",
        ".next",
        "dist",
        "build",
        "out",
        ".pytest_cache",
        ".mypy_cache",
        "coverage",
    )
    exclude_paths: tuple[str, ...] = ()
    max_file_size_bytes: int = 1_048_576  # 1 MiB
    tls_timeout_seconds: float = 5.0
    tls_expiry_warn_days: int = 30
    min_score: int = 0


@dataclass
class AuditReport:
    """Complete cyber-readiness self-audit report."""

    tool_version: str
    generated_at: str
    target_path: str
    enabled_checks: list[str]
    overall_score: int
    readiness_tier: str  # "READY", "MODERATE", "NEEDS_WORK", "CRITICAL"
    category_summaries: list[CategorySummary]
    findings: list[Finding]
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def severity_counts(self) -> dict[str, int]:
        counts = {sev.value: 0 for sev in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def has_findings_at_or_above(self, threshold: Severity) -> bool:
        return any(f.severity.rank >= threshold.rank for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool_version": self.tool_version,
            "generated_at": self.generated_at,
            "target_path": self.target_path,
            "enabled_checks": self.enabled_checks,
            "overall_score": self.overall_score,
            "readiness_tier": self.readiness_tier,
            "severity_counts": self.severity_counts,
            "category_summaries": [c.to_dict() for c in self.category_summaries],
            "findings": [f.to_dict() for f in self.findings],
            "metadata": self.metadata,
        }
