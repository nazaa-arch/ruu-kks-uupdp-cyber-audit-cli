"""Command-line interface for RUU KKS & UU PDP Cyber-Readiness Self-Audit CLI."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Sequence

from cyber_audit.engine import TOOL_VERSION, load_config_file, run_audit
from cyber_audit.models import AuditConfig, Severity
from cyber_audit.reporters import (
    render_json_report,
    render_markdown_report,
    render_text_report,
)
from cyber_audit.rules import list_all_controls

STARTER_CONFIG_JSON = {
    "checks": ["tls", "secrets", "incident"],
    "tls_targets": [],
    "exclude_paths": ["tests/*", "docs/examples/*"],
    "tls_expiry_warn_days": 30,
    "min_score": 75,
}

STARTER_INCIDENT_RUNBOOK = """# Incident Response & UU PDP Breach Notification Runbook

## 1. Peran & Kontak Utama (DPO / PIC)
- **Data Protection Officer (DPO) / Security PIC:** `security@startup.example`
- **Engineering On-Call:** `#incident-response`

## 2. Deteksi & Pencatatan Audit (RUU KKS)
- Semua event autentikasi, perubahan hak akses, dan akses data sensitif dicatat menggunakan structured JSON logging (`audit_log`).
- Retensi log keamanan minimum: 180 hari dengan redaksi otomatis untuk password, token, dan NIK.

## 3. Eskalasi & Notifikasi 3x24 Jam (UU PDP Pasal 46)
1. **T+0 - T+4 jam (Triage & Containment):** Isolasi sistem terdampak, rotasi kredensial/kunci, dan simpan bukti log forensik.
2. **T+4 - T+24 jam (Assessment):** Identifikasi kategori data pribadi terdampak dan jumlah subjek data.
3. **<= 3x24 jam (72 jam):** Kirim pemberitahuan tertulis insiden kegagalan pelindungan data pribadi kepada subjek data dan otoritas terkait sesuai UU PDP Pasal 46.
4. **Koordinasi CSIRT / BSSN:** Laporkan insiden siber kritis ke CSIRT sektor terkait atau BSSN sesuai kerangka RUU KKS.
"""


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cyber-audit",
        description="Zero-dependency CLI auditing startup configs for RUU KKS & UU PDP cyber readiness.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {TOOL_VERSION}",
    )
    subparsers = parser.add_subparsers(dest="command")

    # scan subcommand
    scan_p = subparsers.add_parser(
        "scan",
        help="Scan a project directory (and optional live TLS targets) for readiness gaps.",
    )
    scan_p.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Target directory to audit (default: current directory).",
    )
    scan_p.add_argument(
        "--checks",
        default=None,
        help="Comma-separated checks to run: tls,secrets,incident (default: all).",
    )
    scan_p.add_argument(
        "--target",
        action="append",
        default=[],
        help="Optional live TLS target (host or host:port) to verify. Repeatable.",
    )
    scan_p.add_argument(
        "--config",
        default=None,
        help="Path to .cyberaudit.json config file.",
    )
    scan_p.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Additional relative path glob(s) to exclude. Repeatable.",
    )
    scan_p.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        help="Output report format (default: text).",
    )
    scan_p.add_argument(
        "--output",
        default=None,
        help="Write the formatted report to a file path.",
    )
    scan_p.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "none"),
        default="high",
        help="Exit non-zero if any finding meets or exceeds this severity (default: high).",
    )
    scan_p.add_argument(
        "--min-score",
        type=int,
        default=None,
        help="Exit non-zero if overall readiness score is below this threshold (0-100).",
    )
    scan_p.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colors in text output.",
    )

    # init-config subcommand
    init_p = subparsers.add_parser(
        "init-config",
        help="Generate a starter .cyberaudit.json (and optional UU PDP incident runbook).",
    )
    init_p.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Directory where config files should be created (default: current directory).",
    )
    init_p.add_argument(
        "--with-runbook",
        action="store_true",
        help="Also generate docs/INCIDENT_RESPONSE.md starter template.",
    )
    init_p.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing generated files if present.",
    )

    # list-controls subcommand
    ctrl_p = subparsers.add_parser(
        "list-controls",
        help="List all RUU KKS & UU PDP controls checked by this tool.",
    )
    ctrl_p.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )

    return parser


def _handle_scan(args: argparse.Namespace) -> int:
    target_dir = Path(args.path)
    config_file = Path(args.config) if args.config else target_dir / ".cyberaudit.json"

    if config_file.is_file():
        config = load_config_file(config_file, base_target=str(target_dir))
    else:
        if args.config:
            print(f"Error: config file not found: {config_file}", file=sys.stderr)
            return 2
        config = AuditConfig(target_path=str(target_dir))

    checks = (
        tuple(c.strip().lower() for c in args.checks.split(",") if c.strip())
        if args.checks
        else config.checks
    )
    targets = list(config.tls_targets)
    for raw in args.target:
        targets.extend(t.strip() for t in raw.split(",") if t.strip())

    excludes = tuple(list(config.exclude_paths) + list(args.exclude))
    min_score = args.min_score if args.min_score is not None else config.min_score

    final_config = AuditConfig(
        target_path=str(target_dir),
        checks=checks,
        tls_targets=tuple(targets),
        exclude_dirs=config.exclude_dirs,
        exclude_paths=excludes,
        max_file_size_bytes=config.max_file_size_bytes,
        tls_timeout_seconds=config.tls_timeout_seconds,
        tls_expiry_warn_days=config.tls_expiry_warn_days,
        min_score=min_score,
    )

    try:
        report = run_audit(final_config)
    except (FileNotFoundError, NotADirectoryError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    use_color = not args.no_color and sys.stdout.isatty() and not os.environ.get("NO_COLOR")
    if args.format == "json":
        rendered = render_json_report(report)
    elif args.format == "markdown":
        rendered = render_markdown_report(report)
    else:
        rendered = render_text_report(report, use_color=use_color)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    failed = False
    if args.fail_on != "none":
        threshold = Severity(args.fail_on)
        if report.has_findings_at_or_above(threshold):
            failed = True
    if report.overall_score < final_config.min_score:
        failed = True

    return 1 if failed else 0


def _handle_init_config(args: argparse.Namespace) -> int:
    target_dir = Path(args.path)
    target_dir.mkdir(parents=True, exist_ok=True)

    cfg_path = target_dir / ".cyberaudit.json"
    if cfg_path.exists() and not args.force:
        print(f"Skipped existing file: {cfg_path} (use --force to overwrite)")
    else:
        cfg_path.write_text(json.dumps(STARTER_CONFIG_JSON, indent=2) + "\n", encoding="utf-8")
        print(f"Created {cfg_path}")

    if args.with_runbook:
        runbook_path = target_dir / "docs" / "INCIDENT_RESPONSE.md"
        runbook_path.parent.mkdir(parents=True, exist_ok=True)
        if runbook_path.exists() and not args.force:
            print(f"Skipped existing file: {runbook_path} (use --force to overwrite)")
        else:
            runbook_path.write_text(STARTER_INCIDENT_RUNBOOK, encoding="utf-8")
            print(f"Created {runbook_path}")

    return 0


def _handle_list_controls(args: argparse.Namespace) -> int:
    controls = list_all_controls()
    if args.format == "json":
        payload = [
            {
                "control_id": c.control_id,
                "category": c.category,
                "title": c.title,
                "default_severity": c.default_severity.value,
                "regulations": [
                    {"framework": r.framework, "article": r.article, "summary": r.summary}
                    for r in c.regulations
                ],
                "remediation": c.remediation,
            }
            for c in controls
        ]
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    for ctrl in controls:
        regs = ", ".join(r.format_short() for r in ctrl.regulations)
        print(f"{ctrl.control_id} [{ctrl.category.upper()}] ({ctrl.default_severity.value.upper()}) - {ctrl.title}")
        print(f"    Regulations : {regs}")
        print(f"    Remediation : {ctrl.remediation}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning an OS exit code."""
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.command is None:
        parser.print_help()
        return 0
    if args.command == "scan":
        return _handle_scan(args)
    if args.command == "init-config":
        return _handle_init_config(args)
    if args.command == "list-controls":
        return _handle_list_controls(args)

    parser.print_help()
    return 2
