# RUU KKS & UU PDP Cyber-Readiness Self-Audit CLI

[![CI](https://github.com/nazaa-arch/ruu-kks-uupdp-cyber-audit-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/nazaa-arch/ruu-kks-uupdp-cyber-audit-cli/actions/workflows/ci.yml) ![Update](https://img.shields.io/badge/label-update%20%7C%202026--12--19-2ea44f) ![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

Zero-dependency Python CLI for auditing startup repositories, configurations, and TLS endpoints against foundational **RUU KKS** (*Rancangan Undang-Undang Keamanan dan Ketahanan Siber*) and **UU PDP** (*UU No. 27 Tahun 2022 tentang Pelindungan Data Pribadi*) readiness controls.

Built entirely with the **Python 3.10+ standard library**—no `pip install` or third-party runtime dependencies required.

---

## Purpose & Regulatory Context

Indonesian startups and electronic system operators (*Penyelenggara Sistem Elektronik*) face overlapping technical obligations under **UU PDP** and the accelerated **RUU KKS** legislative agenda:

- **UU PDP Pasal 35 & Pasal 39**: Technical and organizational safeguards to protect personal data in transit and at rest, and to prevent unauthorized access.
- **UU PDP Pasal 46 & Pasal 53**: 3x24-hour (72-hour) breach notification readiness and Data Protection Officer (DPO) / PIC governance.
- **RUU KKS**: Baseline cyber-resilience configuration hygiene, credential protection, structured audit logging, and CSIRT/BSSN incident escalation readiness.

`ruu-kks-uupdp-cyber-audit-cli` (`cyber-audit`) gives engineering and DevSecOps teams a fast, offline-first self-audit tool to catch high-risk misconfigurations in CI/CD or local development before an audit or incident happens.

---

## Key Features

- **TLS & Transport Security (`tls`)**
  - Detects disabled certificate verification (`NODE_TLS_REJECT_UNAUTHORIZED=0`, `PYTHONHTTPSVERIFY=0`, `verify=False`, `InsecureSkipVerify: true`, `rejectUnauthorized: false`).
  - Flags unencrypted database/service URIs (`sslmode=disable`, `ssl=false`, `useSSL=false`).
  - Flags deprecated protocols (`SSLv2`, `SSLv3`, `TLSv1`, `TLSv1.1`) in proxy/server configs (`nginx.conf`, YAML, TOML).
  - Flags non-localhost plaintext `http://` endpoints in configuration files.
  - Optional live TLS endpoint verification (`--target host[:port]`) checking negotiated TLS version and certificate expiration using stdlib `ssl` + `socket`.
- **Secrets & Credential Exposure (`secrets`)**
  - Scans for committed private key blocks (RSA/EC/DSA/OpenSSH) and recognizable cloud/SaaS API token formats.
  - Detects hardcoded passwords, JWT secrets, and database credentials in configs and source files while ignoring placeholders and `.env.example` templates.
  - Checks `.gitignore` hygiene and flags committed `.env` or `.key`/`.pem` files.
  - Automatically masks sensitive evidence in audit outputs.
- **Incident Response & Audit Logging (`incident`)**
  - Checks for security policies or incident runbooks (`SECURITY.md`, `docs/INCIDENT_RESPONSE.md`, etc.).
  - Validates documentation coverage for the **UU PDP 3x24h notification SLA**, **DPO/PIC contact**, and **CSIRT/BSSN escalation**.
  - Detects structured audit-logging setup (`logging.config`, `structlog`, `winston`, `pino`, `logging.json`, retention config).
  - Scans `.log` files and logging statements for unredacted passwords, Bearer tokens, or 16-digit Indonesian NIK patterns.
- **CI/CD & Reporting Ready**
  - Outputs **Text**, **JSON**, or **Markdown** reports (`--format text|json|markdown`).
  - Supports `--fail-on <severity>` and `--min-score <0-100>` thresholds for pull request gates.
  - Includes `init-config --with-runbook` to scaffold `.cyberaudit.json` and a starter UU PDP / RUU KKS incident response runbook.

---

## Architecture

```text
ruu-kks-uupdp-cyber-audit-cli/
├── cyber_audit/
│   ├── __init__.py          # Public package API
│   ├── __main__.py          # `python -m cyber_audit` entrypoint
│   ├── cli.py               # Argument parsing & subcommands (scan, init-config, list-controls)
│   ├── engine.py            # Audit orchestration, .cyberaudit.json loader, scoring & tiers
│   ├── models.py            # Dataclasses: Severity, RegulationRef, Finding, AuditReport
│   ├── reporters.py         # Text (ANSI), JSON, and Markdown report renderers
│   ├── rules.py             # RUU KKS & UU PDP control catalog (TLS-001..INC-004)
│   ├── utils.py             # File walker, placeholder detection, secret masking
│   └── checks/
│       ├── tls_audit.py     # Offline TLS config scanner + live TLS socket checker
│       ├── secrets_audit.py # Key/token/secret scanner + .gitignore hygiene
│       └── incident_audit.py# Runbook & 3x24h SLA check + audit log & PII leak check
├── examples/
│   └── sample_startup/      # Intentionally insecure sample configs for testing
├── tests/                   # Comprehensive Python unittest suite
├── pyproject.toml           # Zero-dependency package metadata
├── LICENSE                  # MIT License
└── README.md
```

---

## Installation

Requires **Python 3.10+** with zero external dependencies.

Run directly from the repository:

```bash
python -m cyber_audit --help
```

Or install locally in editable mode to expose the `cyber-audit` command:

```bash
pip install -e . --no-build-isolation
cyber-audit --help
```

---

## Usage Examples

### 1. Run a full self-audit on a project directory

```bash
python -m cyber_audit scan /path/to/startup-repo
```

### 2. Try against the included insecure sample startup fixture

```bash
python -m cyber_audit scan examples/sample_startup --fail-on high
```

### 3. Scan specific checks and inspect a live TLS endpoint

```bash
python -m cyber_audit scan . --checks tls,incident --target api.example.com:443
```

### 4. Generate Markdown or JSON reports for CI/CD gates

```bash
python -m cyber_audit scan . --format markdown --output audit-report.md --min-score 80
python -m cyber_audit scan . --format json --fail-on critical
```

### 5. Scaffold `.cyberaudit.json` and a starter UU PDP Incident Runbook

```bash
python -m cyber_audit init-config . --with-runbook
```

### 6. List all mapped RUU KKS & UU PDP controls

```bash
python -m cyber_audit list-controls
```

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```

---

## License

MIT License — Copyright (c) 2026 Muhammad Naza Firmansyah. See [LICENSE](LICENSE).
