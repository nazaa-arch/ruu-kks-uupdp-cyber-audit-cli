"""Audit orchestration engine and scoring logic."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from cyber_audit.checks import run_incident_audit, run_secrets_audit, run_tls_audit
from cyber_audit.models import (
    AuditConfig,
    AuditReport,
    CategorySummary,
    Finding,
    Severity,
)

TOOL_VERSION = "0.1.0"

CheckRunner = Callable[[Path, AuditConfig], tuple[list[Finding], int, list[str]]]

CHECK_RUNNERS: dict[str, CheckRunner] = {
    "tls": run_tls_audit,
    "secrets": run_secrets_audit,
    "incident": run_incident_audit,
}


def compute_category_score(findings: list[Finding]) -> int:
    """Calculate a 0-100 category score by subtracting severity penalties."""
    total_penalty = sum(f.severity.penalty for f in findings)
    return max(0, 100 - total_penalty)


def determine_category_status(score: int, findings: list[Finding]) -> str:
    """Determine pass/warn/fail status for a category."""
    if any(f.severity in {Severity.CRITICAL, Severity.HIGH} for f in findings) or score < 60:
        return "fail"
    if findings or score < 85:
        return "warn"
    return "pass"


def determine_readiness_tier(overall_score: int, findings: list[Finding]) -> str:
    """Classify overall cyber-readiness maturity."""
    has_critical = any(f.severity == Severity.CRITICAL for f in findings)
    has_high = any(f.severity == Severity.HIGH for f in findings)
    if has_critical and overall_score < 65:
        return "CRITICAL"
    if overall_score >= 85 and not has_critical and not has_high:
        return "READY"
    if overall_score >= 65 and not has_critical:
        return "MODERATE"
    if overall_score >= 40:
        return "NEEDS_WORK"
    return "CRITICAL"


def load_config_file(config_path: Path, base_target: str = ".") -> AuditConfig:
    """Load AuditConfig overrides from a JSON config file."""
    data = json.loads(config_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Config file '{config_path}' must contain a JSON object.")

    default_cfg = AuditConfig(target_path=base_target)
    checks = tuple(data.get("checks", default_cfg.checks))
    for chk in checks:
        if chk not in CHECK_RUNNERS:
            raise ValueError(f"Unknown check '{chk}' in config '{config_path}'.")

    extra_excludes = tuple(str(p) for p in data.get("exclude_paths", ()))
    exclude_dirs = tuple(str(d) for d in data.get("exclude_dirs", default_cfg.exclude_dirs))
    tls_targets = tuple(str(t) for t in data.get("tls_targets", ()))

    return AuditConfig(
        target_path=str(data.get("target_path", base_target)),
        checks=checks,
        tls_targets=tls_targets,
        exclude_dirs=exclude_dirs,
        exclude_paths=extra_excludes,
        max_file_size_bytes=int(data.get("max_file_size_bytes", default_cfg.max_file_size_bytes)),
        tls_timeout_seconds=float(data.get("tls_timeout_seconds", default_cfg.tls_timeout_seconds)),
        tls_expiry_warn_days=int(data.get("tls_expiry_warn_days", default_cfg.tls_expiry_warn_days)),
        min_score=int(data.get("min_score", default_cfg.min_score)),
    )


def run_audit(config: AuditConfig) -> AuditReport:
    """Execute configured cyber-readiness checks and return an AuditReport."""
    root = Path(config.target_path).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Target path does not exist: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Target path must be a directory: {root}")

    enabled_checks = [c for c in config.checks if c in CHECK_RUNNERS]
    if not enabled_checks:
        raise ValueError("No valid checks enabled. Choose from: tls, secrets, incident.")

    all_findings: list[Finding] = []
    summaries: list[CategorySummary] = []

    for check_name in enabled_checks:
        runner = CHECK_RUNNERS[check_name]
        cat_findings, scanned_items, notes = runner(root, config)
        cat_score = compute_category_score(cat_findings)
        cat_status = determine_category_status(cat_score, cat_findings)
        highest = (
            max(cat_findings, key=lambda f: f.severity.rank).severity.value
            if cat_findings
            else None
        )
        summaries.append(
            CategorySummary(
                category=check_name,
                score=cat_score,
                status=cat_status,
                findings_count=len(cat_findings),
                highest_severity=highest,
                scanned_items=scanned_items,
                notes=notes,
            )
        )
        all_findings.extend(cat_findings)

    all_findings.sort(
        key=lambda f: (
            -f.severity.rank,
            f.category,
            f.control_id,
            f.file_path or "",
            f.line_number or 0,
        )
    )

    overall_score = round(sum(s.score for s in summaries) / len(summaries))
    readiness_tier = determine_readiness_tier(overall_score, all_findings)

    return AuditReport(
        tool_version=TOOL_VERSION,
        generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        target_path=str(root),
        enabled_checks=enabled_checks,
        overall_score=overall_score,
        readiness_tier=readiness_tier,
        category_summaries=summaries,
        findings=all_findings,
        metadata={
            "frameworks": ["RUU KKS", "UU PDP (UU No. 27/2022)"],
            "total_findings": len(all_findings),
        },
    )
