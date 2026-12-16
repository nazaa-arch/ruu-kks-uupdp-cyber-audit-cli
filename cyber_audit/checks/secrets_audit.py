"""Secrets and credential exposure audit checks (RUU KKS & UU PDP)."""

from __future__ import annotations

import re
from pathlib import Path

from cyber_audit.models import AuditConfig, Finding, Severity
from cyber_audit.rules import get_control
from cyber_audit.utils import (
    is_placeholder_value,
    iter_project_files,
    mask_secret,
    read_text_safe,
)

# Constructed to avoid self-matching during repository scans.
PRIVATE_KEY_PATTERN = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE" + r" KEY-----"
)

TOKEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS Access Key ID", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("GitHub Classic Token", re.compile(r"\b(ghp_[A-Za-z0-9]{36})\b")),
    ("GitHub Fine-Grained Token", re.compile(r"\b(github_pat_[A-Za-z0-9_]{20,})\b")),
    ("GitLab Personal Token", re.compile(r"\b(glpat-[A-Za-z0-9\-_]{20,})\b")),
    ("Slack Token", re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,48})\b")),
    ("Stripe Live Secret Key", re.compile(r"\b(sk_live_[0-9a-zA-Z]{16,})\b")),
    ("Google API Key", re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b")),
)

ASSIGNMENT_PATTERN = re.compile(
    r"""(?ix)
    \b(
        [A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|SECRET_KEY|JWT_SECRET|API_KEY|API_SECRET|ACCESS_TOKEN|PRIVATE_KEY|AUTH_TOKEN|SIGNING_KEY|DATABASE_URL|DB_PASSWORD)
        |password|passwd|secret_key|jwt_secret|api_key|api_secret|access_token|client_secret|db_password
    )\b
    \s*[:=]\s*
    (['"]?)([^'"\s#;,]{6,})\2
    """
)

URI_CREDENTIAL_PATTERN = re.compile(
    r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/@]+:([^@\s/]{4,})@"
)

TEMPLATE_NAME_MARKERS = (".example", ".sample", ".template", ".dist")
DOC_EXTENSIONS = frozenset({".md", ".rst", ".txt"})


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


def _is_template_file(file_path: Path) -> bool:
    lower = file_path.name.lower()
    return any(marker in lower for marker in TEMPLATE_NAME_MARKERS)


def _check_gitignore_hygiene(root: Path, rel_paths: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    gitignore_path = root / ".gitignore"
    gitignore_text = read_text_safe(gitignore_path) if gitignore_path.is_file() else ""
    gitignore_lines = {
        line.strip().lstrip("/")
        for line in gitignore_text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    }

    has_env_ignore = any(
        pat in gitignore_lines for pat in (".env", ".env*", ".env.*", "*.env")
    )

    sensitive_files = [
        p
        for p in rel_paths
        if (
            (Path(p).name == ".env" or Path(p).name.startswith(".env."))
            and not _is_template_file(Path(p))
        )
        or Path(p).suffix.lower() in {".pem", ".key", ".p12", ".pfx"}
    ]

    for s_path in sensitive_files:
        findings.append(
            _make_finding(
                "SEC-004",
                severity=Severity.HIGH,
                description=f"Sensitive file '{s_path}' is present in the workspace and risks exposure if committed.",
                file_path=s_path,
                evidence=f"sensitive_file={s_path}",
            )
        )

    if gitignore_path.is_file() and not has_env_ignore:
        findings.append(
            _make_finding(
                "SEC-004",
                severity=Severity.MEDIUM,
                description=".gitignore does not explicitly exclude .env files.",
                file_path=".gitignore",
                evidence="missing .env ignore rule",
            )
        )
    elif not gitignore_path.is_file() and rel_paths:
        findings.append(
            _make_finding(
                "SEC-004",
                severity=Severity.MEDIUM,
                description="Repository has no .gitignore file to prevent accidental commits of .env or key files.",
                evidence="missing .gitignore",
            )
        )

    return findings


def run_secrets_audit(root: Path, config: AuditConfig) -> tuple[list[Finding], int, list[str]]:
    """Scan workspace files for committed private keys, tokens, and hardcoded secrets."""
    findings: list[Finding] = []
    scanned_files = 0
    seen_rel_paths: list[str] = []
    notes: list[str] = []

    for file_path, rel_path in iter_project_files(root, config):
        seen_rel_paths.append(rel_path)
        if file_path.suffix.lower() in DOC_EXTENSIONS:
            continue
        if _is_template_file(file_path):
            continue

        text = read_text_safe(file_path)
        if text is None:
            continue
        scanned_files += 1

        for idx, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue

            if PRIVATE_KEY_PATTERN.search(line):
                findings.append(
                    _make_finding(
                        "SEC-001",
                        file_path=rel_path,
                        line_number=idx,
                        evidence="Private key header detected",
                    )
                )
                continue

            matched_token = False
            for label, pattern in TOKEN_PATTERNS:
                match = pattern.search(line)
                if match:
                    token_val = match.group(1)
                    findings.append(
                        _make_finding(
                            "SEC-002",
                            description=f"Detected potential {label} in '{rel_path}'.",
                            file_path=rel_path,
                            line_number=idx,
                            evidence=f"{label}: {mask_secret(token_val)}",
                        )
                    )
                    matched_token = True
                    break
            if matched_token:
                continue

            if stripped.startswith("#") or stripped.startswith("//"):
                continue

            uri_match = URI_CREDENTIAL_PATTERN.search(line)
            if uri_match:
                raw_pw = uri_match.group(1)
                if not is_placeholder_value(raw_pw):
                    findings.append(
                        _make_finding(
                            "SEC-003",
                            description=f"Hardcoded database/service credential in connection URI in '{rel_path}'.",
                            file_path=rel_path,
                            line_number=idx,
                            evidence=f"URI password={mask_secret(raw_pw, keep_prefix=2)}",
                        )
                    )
                    continue

            assign_match = ASSIGNMENT_PATTERN.search(line)
            if assign_match:
                key_name = assign_match.group(1)
                raw_val = assign_match.group(3)
                if not is_placeholder_value(raw_val) and not raw_val.startswith(("http://", "https://")):
                    findings.append(
                        _make_finding(
                            "SEC-003",
                            description=f"Hardcoded secret/password assigned to '{key_name}' in '{rel_path}'.",
                            file_path=rel_path,
                            line_number=idx,
                            evidence=f"{key_name}={mask_secret(raw_val, keep_prefix=2)}",
                        )
                    )

    findings.extend(_check_gitignore_hygiene(root, seen_rel_paths))
    return findings, scanned_files, notes
