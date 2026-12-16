"""Regulatory control catalog mapping checks to RUU KKS & UU PDP."""

from __future__ import annotations

from cyber_audit.models import ControlDefinition, RegulationRef, Severity

# Reusable regulatory references
UU_PDP_PASAL_35 = RegulationRef(
    framework="UU PDP (UU No. 27/2022)",
    article="Pasal 35",
    summary="Pengendali Data Pribadi wajib melindungi dan memastikan keamanan Data Pribadi melalui langkah teknis dan operasional.",
)
UU_PDP_PASAL_39 = RegulationRef(
    framework="UU PDP (UU No. 27/2022)",
    article="Pasal 39",
    summary="Kewajiban mencegah Data Pribadi diakses secara tidak sah melalui sistem keamanan yang memadai.",
)
UU_PDP_PASAL_46 = RegulationRef(
    framework="UU PDP (UU No. 27/2022)",
    article="Pasal 46",
    summary="Kewajiban pemberitahuan tertulis paling lambat 3x24 jam jika terjadi kegagalan pelindungan Data Pribadi.",
)
UU_PDP_PASAL_53 = RegulationRef(
    framework="UU PDP (UU No. 27/2022)",
    article="Pasal 53",
    summary="Penunjukan pejabat/petugas yang melaksanakan fungsi pelindungan Data Pribadi (DPO) dan tata kelola kepatuhan.",
)

RUU_KKS_CONFIG = RegulationRef(
    framework="RUU KKS",
    article="Pengamanan Infrastruktur & Sistem Elektronik",
    summary="Kewajiban penyelenggara sistem elektronik menerapkan standar konfigurasi aman, enkripsi kanal komunikasi, dan manajemen kerentanan.",
)
RUU_KKS_ACCESS = RegulationRef(
    framework="RUU KKS",
    article="Pelindungan Kredensial & Akses Sistem",
    summary="Pengendalian ketat terhadap kredensial, kunci kriptografi, dan rahasia aplikasi guna mencegah kompromi sistem.",
)
RUU_KKS_INCIDENT = RegulationRef(
    framework="RUU KKS",
    article="Deteksi, Pencatatan & Respons Insiden Siber",
    summary="Kesiapan pencatatan log audit, prosedur respons insiden, dan eskalasi koordinasi insiden siber (CSIRT/BSSN).",
)


CONTROLS: dict[str, ControlDefinition] = {
    "TLS-001": ControlDefinition(
        control_id="TLS-001",
        category="tls",
        title="TLS verification disabled in configuration",
        description="Configuration explicitly disables TLS/SSL certificate verification, exposing traffic to MitM interception.",
        default_severity=Severity.CRITICAL,
        regulations=(UU_PDP_PASAL_35, RUU_KKS_CONFIG),
        remediation="Remove verification bypass flags (e.g., NODE_TLS_REJECT_UNAUTHORIZED=0, ssl_verify=false, InsecureSkipVerify) and validate trusted CA certificates.",
    ),
    "TLS-002": ControlDefinition(
        control_id="TLS-002",
        category="tls",
        title="Unencrypted database or transport connection string",
        description="Connection string or reverse proxy configuration disables TLS/SSL encryption for data in transit.",
        default_severity=Severity.HIGH,
        regulations=(UU_PDP_PASAL_35, UU_PDP_PASAL_39, RUU_KKS_CONFIG),
        remediation="Enforce encrypted connections (e.g., sslmode=require or sslmode=verify-full) for databases and internal/external services.",
    ),
    "TLS-003": ControlDefinition(
        control_id="TLS-003",
        category="tls",
        title="Deprecated TLS/SSL protocol configured",
        description="Configuration allows obsolete protocols (SSLv2, SSLv3, TLSv1.0, or TLSv1.1) vulnerable to known cryptographic attacks.",
        default_severity=Severity.HIGH,
        regulations=(UU_PDP_PASAL_35, RUU_KKS_CONFIG),
        remediation="Restrict allowed protocols to TLSv1.2 and TLSv1.3 only.",
    ),
    "TLS-004": ControlDefinition(
        control_id="TLS-004",
        category="tls",
        title="Plaintext HTTP endpoint in non-local configuration",
        description="Configuration references a non-localhost http:// URL where HTTPS should protect payloads or webhooks.",
        default_severity=Severity.MEDIUM,
        regulations=(UU_PDP_PASAL_35, RUU_KKS_CONFIG),
        remediation="Upgrade external endpoints and webhook callbacks to https:// and enable HTTP-to-HTTPS redirection.",
    ),
    "TLS-005": ControlDefinition(
        control_id="TLS-005",
        category="tls",
        title="Live endpoint TLS protocol or certificate issue",
        description="Target TLS endpoint uses a weak protocol, invalid/expired certificate, or certificate nearing expiration.",
        default_severity=Severity.HIGH,
        regulations=(UU_PDP_PASAL_35, RUU_KKS_CONFIG),
        remediation="Serve TLS 1.2/1.3 with a valid, non-expired certificate matching the target hostname and automate renewal.",
    ),
    "SEC-001": ControlDefinition(
        control_id="SEC-001",
        category="secrets",
        title="Private cryptographic key committed in repository",
        description="A PEM/OpenSSH private key block was detected in repository files.",
        default_severity=Severity.CRITICAL,
        regulations=(UU_PDP_PASAL_39, RUU_KKS_ACCESS),
        remediation="Immediately revoke/rotate the compromised key, purge it from git history, and load keys via a secret manager or runtime mount.",
    ),
    "SEC-002": ControlDefinition(
        control_id="SEC-002",
        category="secrets",
        title="Cloud or third-party API token exposed",
        description="A recognizable cloud provider, payment, or SaaS API token pattern was detected in source or config files.",
        default_severity=Severity.CRITICAL,
        regulations=(UU_PDP_PASAL_39, RUU_KKS_ACCESS),
        remediation="Revoke and rotate the exposed token immediately, move secrets to environment injection or KMS, and add secret scanning in CI.",
    ),
    "SEC-003": ControlDefinition(
        control_id="SEC-003",
        category="secrets",
        title="Hardcoded password or application secret in config/code",
        description="A non-placeholder password, JWT secret, or API secret appears hardcoded in configuration or code.",
        default_severity=Severity.HIGH,
        regulations=(UU_PDP_PASAL_35, UU_PDP_PASAL_39, RUU_KKS_ACCESS),
        remediation="Replace hardcoded secrets with environment variables or secret manager references; commit only sanitized .env.example templates.",
    ),
    "SEC-004": ControlDefinition(
        control_id="SEC-004",
        category="secrets",
        title="Sensitive environment or key files not excluded by .gitignore",
        description="Repository contains .env or private key files or lacks .gitignore protections against committing secrets.",
        default_severity=Severity.HIGH,
        regulations=(UU_PDP_PASAL_39, RUU_KKS_ACCESS),
        remediation="Add .env, .env.*, *.pem, and *.key patterns to .gitignore and keep only .env.example in version control.",
    ),
    "INC-001": ControlDefinition(
        control_id="INC-001",
        category="incident",
        title="Missing incident response or security policy documentation",
        description="No incident response runbook or SECURITY.md policy was found to guide breach containment and reporting.",
        default_severity=Severity.HIGH,
        regulations=(UU_PDP_PASAL_46, RUU_KKS_INCIDENT),
        remediation="Create SECURITY.md or docs/INCIDENT_RESPONSE.md covering severity triage, containment, BSSN/CSIRT coordination, and UU PDP 3x24h notification.",
    ),
    "INC-002": ControlDefinition(
        control_id="INC-002",
        category="incident",
        title="Incident documentation lacks UU PDP 3x24h / DPO / CSIRT readiness details",
        description="Existing security or incident documentation omits explicit 72-hour (3x24 jam) notification SLA, DPO contact, or CSIRT/BSSN escalation path.",
        default_severity=Severity.MEDIUM,
        regulations=(UU_PDP_PASAL_46, UU_PDP_PASAL_53, RUU_KKS_INCIDENT),
        remediation="Update incident runbooks to explicitly document the 3x24-hour UU PDP breach notification SLA, DPO/PIC contact, and CSIRT/BSSN reporting workflow.",
    ),
    "INC-003": ControlDefinition(
        control_id="INC-003",
        category="incident",
        title="No structured audit logging configuration or evidence detected",
        description="No structured logging config, audit trail setup, or log retention policy was detected in the scanned project.",
        default_severity=Severity.MEDIUM,
        regulations=(UU_PDP_PASAL_35, RUU_KKS_INCIDENT),
        remediation="Configure structured JSON audit logging for authentication, privilege changes, and data access with defined retention.",
    ),
    "INC-004": ControlDefinition(
        control_id="INC-004",
        category="incident",
        title="Potential PII or credential leakage in logs / log configuration",
        description="Log files or logging configuration appear to record raw passwords, authorization headers, tokens, or unmasked Indonesian NIK/PII.",
        default_severity=Severity.HIGH,
        regulations=(UU_PDP_PASAL_35, UU_PDP_PASAL_39, RUU_KKS_INCIDENT),
        remediation="Implement log scrubbing/redaction for passwords, Authorization headers, tokens, and personal identity numbers (NIK) before writing logs.",
    ),
}


def get_control(control_id: str) -> ControlDefinition:
    """Return a registered ControlDefinition by ID."""
    return CONTROLS[control_id]


def list_all_controls() -> list[ControlDefinition]:
    """Return all controls sorted by control_id."""
    return [CONTROLS[k] for k in sorted(CONTROLS)]
