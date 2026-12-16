"""Report formatters for terminal text, JSON, and Markdown output."""

from __future__ import annotations

import json

from cyber_audit.models import AuditReport, Severity

ANSI_RESET = "\033[0m"
ANSI_BOLD = "\033[1m"
ANSI_DIM = "\033[2m"
ANSI_COLORS = {
    "critical": "\033[91m",
    "high": "\033[31m",
    "medium": "\033[33m",
    "low": "\033[36m",
    "info": "\033[34m",
    "pass": "\033[32m",
    "warn": "\033[33m",
    "fail": "\033[91m",
    "READY": "\033[32m",
    "MODERATE": "\033[33m",
    "NEEDS_WORK": "\033[31m",
    "CRITICAL": "\033[91m",
}


def _paint(text: str, key: str, use_color: bool) -> str:
    if not use_color:
        return text
    code = ANSI_COLORS.get(key, "")
    return f"{code}{text}{ANSI_RESET}" if code else text


def render_json_report(report: AuditReport) -> str:
    """Serialize an AuditReport into formatted JSON."""
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def render_text_report(report: AuditReport, use_color: bool = True) -> str:
    """Render a human-friendly CLI audit report."""
    lines: list[str] = []
    title = "RUU KKS & UU PDP Cyber-Readiness Self-Audit"
    lines.append(f"{ANSI_BOLD if use_color else ''}{title}{ANSI_RESET if use_color else ''}")
    lines.append("=" * len(title))
    lines.append(f"Target       : {report.target_path}")
    lines.append(f"Generated At : {report.generated_at}")
    lines.append(f"Checks       : {', '.join(report.enabled_checks)}")
    tier_str = _paint(report.readiness_tier, report.readiness_tier, use_color)
    lines.append(f"Score / Tier : {report.overall_score}/100 [{tier_str}]")
    lines.append("")

    lines.append("Category Summary")
    lines.append("-" * 64)
    lines.append(f"{'Category':<12} {'Score':<10} {'Status':<8} {'Findings':<10} {'Scanned':<8}")
    for summary in report.category_summaries:
        status_str = _paint(summary.status.upper(), summary.status, use_color)
        lines.append(
            f"{summary.category:<12} {summary.score:>3}/100    {status_str:<8} "
            f"{summary.findings_count:<10} {summary.scanned_items:<8}"
        )
    lines.append("")

    counts = report.severity_counts
    lines.append(
        "Severity Breakdown: "
        + ", ".join(f"{sev.value}={counts[sev.value]}" for sev in reversed(list(Severity)))
    )
    lines.append("")

    if not report.findings:
        lines.append(_paint("No security or compliance gaps detected.", "pass", use_color))
        return "\n".join(lines)

    lines.append(f"Findings ({len(report.findings)})")
    lines.append("-" * 64)
    for idx, finding in enumerate(report.findings, start=1):
        sev_label = _paint(finding.severity.value.upper(), finding.severity.value, use_color)
        loc = finding.file_path or "<project>"
        if finding.line_number is not None:
            loc = f"{loc}:{finding.line_number}"
        regs = ", ".join(r.format_short() for r in finding.regulations)
        lines.append(f"[{idx}] [{sev_label}] {finding.control_id} - {finding.title}")
        lines.append(f"    Location   : {loc}")
        lines.append(f"    Regulation : {regs}")
        lines.append(f"    Detail     : {finding.description}")
        if finding.evidence:
            lines.append(f"    Evidence   : {finding.evidence}")
        lines.append(f"    Fix        : {finding.remediation}")
        lines.append("")

    return "\n".join(lines).rstrip()


def render_markdown_report(report: AuditReport) -> str:
    """Render an AuditReport as Markdown for documentation or CI PR summaries."""
    lines: list[str] = [
        "# RUU KKS & UU PDP Cyber-Readiness Self-Audit Report",
        "",
        f"- **Target:** `{report.target_path}`",
        f"- **Generated:** `{report.generated_at}`",
        f"- **Enabled Checks:** `{', '.join(report.enabled_checks)}`",
        f"- **Readiness Score:** **{report.overall_score}/100** (`{report.readiness_tier}`)",
        "",
        "## Category Summary",
        "",
        "| Category | Score | Status | Findings | Scanned Items |",
        "| --- | ---: | --- | ---: | ---: |",
    ]
    for s in report.category_summaries:
        lines.append(
            f"| `{s.category}` | {s.score}/100 | `{s.status.upper()}` | {s.findings_count} | {s.scanned_items} |"
        )
    lines.append("")

    if not report.findings:
        lines.append("All checked controls passed with zero findings.")
        return "\n".join(lines)

    lines.extend(["## Findings", ""])
    for finding in report.findings:
        loc = finding.file_path or "<project>"
        if finding.line_number is not None:
            loc = f"{loc}:{finding.line_number}"
        regs = "; ".join(r.format_short() for r in finding.regulations)
        lines.append(f"### [{finding.severity.value.upper()}] {finding.control_id}: {finding.title}")
        lines.append(f"- **Location:** `{loc}`")
        lines.append(f"- **Regulations:** {regs}")
        lines.append(f"- **Description:** {finding.description}")
        if finding.evidence:
            lines.append(f"- **Evidence:** `{finding.evidence}`")
        lines.append(f"- **Remediation:** {finding.remediation}")
        lines.append("")

    return "\n".join(lines).rstrip()
