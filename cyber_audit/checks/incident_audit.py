"""Incident response readiness & audit logging checks (RUU KKS & UU PDP Pasal 46)."""

from __future__ import annotations

import re
from pathlib import Path

from cyber_audit.models import AuditConfig, Finding, Severity
from cyber_audit.rules import get_control
from cyber_audit.utils import iter_project_files, mask_secret, read_text_safe

INCIDENT_DOC_KEYWORDS = (
    "security",
    "incident",
    "breach",
    "csirt",
    "runbook",
    "playbook",
    "pdp",
    "respon",
)

LOGGING_EVIDENCE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:structlog|winston|pino|bunyan|log4j|logback|zap\.New|slog\.New)\b"),
    re.compile(r"\blogging\.(?:config|dictConfig|basicConfig|getLogger)\b"),
    re.compile(r"\b(?:audit_log|auditLog|security_log|retention_days|log_retention|JSONFormatter)\b", re.IGNORECASE),
)

RAW_SECRET_IN_LOG_CODE = re.compile(
    r"(?:logger|logging|console|log)\.(?:debug|info|warn|warning|error)\s*\([^\n]*(?:\bpassword\b|\bpasswd\b|\bclient_secret\b|\bauthorization\b|\baccess_token\b)",
    re.IGNORECASE,
)

RAW_LOG_LEAK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Raw password in log file", re.compile(r"\b(?:password|passwd)\s*[:=]\s*([^\s,;\"']{4,})", re.IGNORECASE)),
    ("Bearer token in log file", re.compile(r"\bAuthorization\s*:\s*Bearer\s+([A-Za-z0-9\-._~+/]+=*)", re.IGNORECASE)),
    ("Unmasked 16-digit NIK in log file", re.compile(r"\bnik\s*[:=]\s*['\"]?(\d{16})\b", re.IGNORECASE)),
)


def _make_finding(
    control_id: str,
    *,
    severity: Severity | None = None,
    description: str | None = None,
    file_path: str | None = None,
    line_number: int | None = None,
    evidence: str | None = None,
) -> Finding:
    ctrl = get_control(control_id)
    return Finding(
        control_id=ctrl.control_id,
        category=ctrl.category,
        title=ctrl.title,
        severity=severity or ctrl.default_severity,
        description=description or ctrl.description,
        remediation=ctrl.remediation,
        regulations=list(ctrl.regulations),
        file_path=file_path,
        line_number=line_number,
        evidence=evidence,
    )


def _is_incident_doc(rel_path: str) -> bool:
    path = Path(rel_path)
    if path.suffix.lower() not in {".md", ".txt", ".rst", ".adoc"}:
        return False
    lower = rel_path.lower()
    if lower == "readme.md":
        return False
    return any(kw in lower for kw in INCIDENT_DOC_KEYWORDS)


def _evaluate_incident_doc_pillars(combined_text: str) -> list[str]:
    lower = combined_text.lower()
    missing: list[str] = []
    if not any(tok in lower for tok in ("3x24", "3 x 24", "72 jam", "72 hour", "72-hour", "72h")):
        missing.append("UU PDP 3x24h (72-hour) breach notification timeline")
    if not any(tok in lower for tok in ("dpo", "data protection officer", "pejabat pelindungan data", "pic")):
        missing.append("DPO / PDP contact role")
    if not any(tok in lower for tok in ("bssn", "csirt", "kominfo", "komdigi", "eskalasi", "escalation")):
        missing.append("CSIRT / BSSN escalation path")
    return missing


def run_incident_audit(root: Path, config: AuditConfig) -> tuple[list[Finding], int, list[str]]:
    """Audit incident response documentation, audit logging readiness, and log PII leakage."""
    findings: list[Finding] = []
    scanned_files = 0
    notes: list[str] = []

    incident_docs: list[tuple[str, str]] = []
    has_logging_evidence = False

    for file_path, rel_path in iter_project_files(root, config):
        text = read_text_safe(file_path)
        if text is None:
            continue
        scanned_files += 1

        if _is_incident_doc(rel_path):
            incident_docs.append((rel_path, text))

        suffix = file_path.suffix.lower()
        name_lower = file_path.name.lower()

        if "logging" in name_lower and suffix in {".json", ".yaml", ".yml", ".ini", ".conf", ".toml"}:
            has_logging_evidence = True

        if suffix in {".py", ".js", ".ts", ".go", ".rb", ".php", ".yaml", ".yml", ".json", ".toml"}:
            for pattern in LOGGING_EVIDENCE_PATTERNS:
                if pattern.search(text):
                    has_logging_evidence = True
                    break

            for idx, line in enumerate(text.splitlines(), start=1):
                if RAW_SECRET_IN_LOG_CODE.search(line):
                    lower_line = line.lower()
                    if any(safe in lower_line for safe in ("redact", "mask", "sanitize", "hash", "***")):
                        continue
                    findings.append(
                        _make_finding(
                            "INC-004",
                            severity=Severity.MEDIUM,
                            description=f"Logging statement in '{rel_path}' may emit unredacted credentials or authorization headers.",
                            file_path=rel_path,
                            line_number=idx,
                            evidence=line.strip()[:120],
                        )
                    )

        if suffix == ".log" or name_lower.endswith(".log.txt"):
            for idx, line in enumerate(text.splitlines(), start=1):
                for label, pattern in RAW_LOG_LEAK_PATTERNS:
                    match = pattern.search(line)
                    if match:
                        secret_val = match.group(1)
                        findings.append(
                            _make_finding(
                                "INC-004",
                                severity=Severity.HIGH,
                                description=f"{label} detected in '{rel_path}'.",
                                file_path=rel_path,
                                line_number=idx,
                                evidence=f"{label}: {mask_secret(secret_val, keep_prefix=3)}",
                            )
                        )
                        break

    if not incident_docs:
        findings.append(_make_finding("INC-001"))
    else:
        combined = "\n".join(content for _, content in incident_docs)
        missing_pillars = _evaluate_incident_doc_pillars(combined)
        if missing_pillars:
            findings.append(
                _make_finding(
                    "INC-002",
                    description="Incident documentation is missing: " + "; ".join(missing_pillars) + ".",
                    file_path=incident_docs[0][0],
                    evidence="missing=" + ", ".join(missing_pillars),
                )
            )
        notes.append(f"Reviewed {len(incident_docs)} incident/security document(s).")

    if not has_logging_evidence:
        findings.append(_make_finding("INC-003"))

    return findings, scanned_files, notes
