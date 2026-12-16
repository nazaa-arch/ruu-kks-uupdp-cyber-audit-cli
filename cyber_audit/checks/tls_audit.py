"""TLS configuration and live endpoint readiness checks (RUU KKS & UU PDP)."""

from __future__ import annotations

import re
import socket
import ssl
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from cyber_audit.models import AuditConfig, Finding, Severity
from cyber_audit.rules import get_control
from cyber_audit.utils import iter_project_files, read_text_safe

CONFIG_AND_CODE_EXTENSIONS = frozenset(
    {
        ".env",
        ".conf",
        ".cfg",
        ".ini",
        ".properties",
        ".yaml",
        ".yml",
        ".toml",
        ".json",
        ".py",
        ".js",
        ".ts",
        ".tsx",
        ".jsx",
        ".go",
        ".rb",
        ".php",
        ".sh",
    }
)

CONFIG_ONLY_EXTENSIONS = frozenset(
    {
        ".env",
        ".conf",
        ".cfg",
        ".ini",
        ".properties",
        ".yaml",
        ".yml",
        ".toml",
        ".json",
    }
)

TLS_DISABLE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "NODE_TLS_REJECT_UNAUTHORIZED=0",
        re.compile(r"NODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*['\"]?0['\"]?", re.IGNORECASE),
    ),
    (
        "PYTHONHTTPSVERIFY=0",
        re.compile(r"PYTHONHTTPSVERIFY\s*[:=]\s*['\"]?0['\"]?", re.IGNORECASE),
    ),
    (
        "SSL/TLS verification disabled",
        re.compile(
            r"(?:ssl_verify|verify_ssl|tls_verify|rejectUnauthorized)\s*[:=]\s*['\"]?false['\"]?",
            re.IGNORECASE,
        ),
    ),
    (
        "Go InsecureSkipVerify enabled",
        re.compile(r"InsecureSkipVerify\s*:\s*true", re.IGNORECASE),
    ),
    (
        "Python HTTP client verify=False",
        re.compile(r"\bverify\s*=\s*False\b"),
    ),
)

UNENCRYPTED_DB_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"[?&]sslmode\s*=\s*disable\b", re.IGNORECASE),
    re.compile(r"[?&](?:ssl|tls|useSSL)\s*=\s*false\b", re.IGNORECASE),
    re.compile(r"(?:ssl_mode|sslmode|tls_mode)\s*[:=]\s*['\"]?(?:disable|off|none)['\"]?", re.IGNORECASE),
)

WEAK_PROTOCOL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?:ssl_protocols|tls_min_version|min_tls_version|MinVersion|sslProtocol)\s*[:=]?\s*[^\n#]*(?:\bSSLv[23]\b|\bTLSv1(?:\.0|\.1)?\b(?!\.2|\.3))",
        re.IGNORECASE,
    ),
)

HTTP_URL_PATTERN = re.compile(r"http://([A-Za-z0-9.\-_:\[\]]+)")

LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "0.0.0.0", "::1", "host.docker.internal"})
IGNORED_HTTP_PREFIXES = ("www.w3.org", "schemas.", "xmlns.")


def _is_tls_scannable_file(file_path: Path) -> bool:
    name_lower = file_path.name.lower()
    if name_lower.startswith(".env") or name_lower in {"caddyfile", "nginx.conf"}:
        return True
    if "docker-compose" in name_lower and file_path.suffix.lower() in {".yml", ".yaml"}:
        return True
    return file_path.suffix.lower() in CONFIG_AND_CODE_EXTENSIONS


def _is_config_file(file_path: Path) -> bool:
    name_lower = file_path.name.lower()
    if name_lower.startswith(".env") or name_lower in {"caddyfile", "nginx.conf"}:
        return True
    return file_path.suffix.lower() in CONFIG_ONLY_EXTENSIONS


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


def parse_tls_target(raw_target: str) -> tuple[str, int]:
    """Parse a host, host:port, or https://host[:port] target."""
    cleaned = raw_target.strip()
    if "://" in cleaned:
        parsed = urlparse(cleaned)
        host = parsed.hostname or cleaned
        port = parsed.port or 443
        return host, port
    if ":" in cleaned and not cleaned.startswith("["):
        host_part, port_part = cleaned.rsplit(":", 1)
        if port_part.isdigit():
            return host_part, int(port_part)
    return cleaned, 443


def check_live_tls_endpoint(
    raw_target: str,
    *,
    timeout: float = 5.0,
    expiry_warn_days: int = 30,
) -> list[Finding]:
    """Connect to a live TLS endpoint and validate protocol version and cert expiry."""
    host, port = parse_tls_target(raw_target)
    target_label = f"{host}:{port}"
    findings: list[Finding] = []
    ctx = ssl.create_default_context()

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
                protocol = tls_sock.version() or "unknown"
                cert = tls_sock.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        findings.append(
            _make_finding(
                "TLS-005",
                severity=Severity.CRITICAL,
                description=f"TLS certificate verification failed for {target_label}: {exc.verify_message}",
                evidence=f"target={target_label}",
            )
        )
        return findings
    except (ssl.SSLError, OSError, TimeoutError) as exc:
        findings.append(
            _make_finding(
                "TLS-005",
                severity=Severity.HIGH,
                description=f"Unable to establish verified TLS connection to {target_label}: {exc}",
                evidence=f"target={target_label}",
            )
        )
        return findings

    if protocol in {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}:
        findings.append(
            _make_finding(
                "TLS-005",
                severity=Severity.HIGH,
                description=f"Endpoint {target_label} negotiated deprecated protocol {protocol}.",
                evidence=f"target={target_label} protocol={protocol}",
            )
        )

    not_after = cert.get("notAfter") if cert else None
    if not_after:
        expiry_ts = ssl.cert_time_to_seconds(not_after)
        now_ts = datetime.now(timezone.utc).timestamp()
        days_left = int((expiry_ts - now_ts) // 86400)
        if days_left < 0:
            findings.append(
                _make_finding(
                    "TLS-005",
                    severity=Severity.CRITICAL,
                    description=f"TLS certificate for {target_label} expired {-days_left} day(s) ago.",
                    evidence=f"target={target_label} notAfter={not_after}",
                )
            )
        elif days_left <= expiry_warn_days:
            findings.append(
                _make_finding(
                    "TLS-005",
                    severity=Severity.MEDIUM,
                    description=f"TLS certificate for {target_label} expires in {days_left} day(s).",
                    evidence=f"target={target_label} notAfter={not_after}",
                )
            )

    return findings


def run_tls_audit(root: Path, config: AuditConfig) -> tuple[list[Finding], int, list[str]]:
    """Audit repository configurations and optional live endpoints for TLS readiness."""
    findings: list[Finding] = []
    scanned_files = 0
    notes: list[str] = []

    for file_path, rel_path in iter_project_files(root, config):
        if not _is_tls_scannable_file(file_path):
            continue
        text = read_text_safe(file_path)
        if text is None:
            continue
        scanned_files += 1
        is_cfg = _is_config_file(file_path)

        for idx, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("//"):
                continue

            for label, pattern in TLS_DISABLE_PATTERNS:
                if pattern.search(line):
                    findings.append(
                        _make_finding(
                            "TLS-001",
                            file_path=rel_path,
                            line_number=idx,
                            evidence=f"{label}: {stripped[:120]}",
                        )
                    )
                    break

            for db_pattern in UNENCRYPTED_DB_PATTERNS:
                if db_pattern.search(line):
                    sanitized = re.sub(
                        r"(://[^:\s/@]+:)([^@\s/]+)(@)",
                        r"\1***[REDACTED]\3",
                        stripped[:120],
                    )
                    findings.append(
                        _make_finding(
                            "TLS-002",
                            file_path=rel_path,
                            line_number=idx,
                            evidence=sanitized,
                        )
                    )
                    break

            for proto_pattern in WEAK_PROTOCOL_PATTERNS:
                if proto_pattern.search(line):
                    findings.append(
                        _make_finding(
                            "TLS-003",
                            file_path=rel_path,
                            line_number=idx,
                            evidence=stripped[:120],
                        )
                    )
                    break

            if is_cfg:
                for match in HTTP_URL_PATTERN.finditer(line):
                    host_port = match.group(1).lower()
                    host = host_port.split(":", 1)[0]
                    if host in LOCAL_HOSTS or host.startswith(IGNORED_HTTP_PREFIXES):
                        continue
                    findings.append(
                        _make_finding(
                            "TLS-004",
                            file_path=rel_path,
                            line_number=idx,
                            evidence=f"http://{host_port}",
                        )
                    )
                    break

    for target in config.tls_targets:
        findings.extend(
            check_live_tls_endpoint(
                target,
                timeout=config.tls_timeout_seconds,
                expiry_warn_days=config.tls_expiry_warn_days,
            )
        )
    if config.tls_targets:
        notes.append(f"Checked {len(config.tls_targets)} live TLS endpoint(s).")

    return findings, scanned_files, notes
