"""Unit tests for TLS configuration and live endpoint checks."""

from __future__ import annotations

import ssl
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

from cyber_audit.checks.tls_audit import (
    check_live_tls_endpoint,
    parse_tls_target,
    run_tls_audit,
)
from cyber_audit.models import AuditConfig, Severity


class TestTlsAudit(unittest.TestCase):
    def test_parse_tls_target_variants(self) -> None:
        self.assertEqual(parse_tls_target("api.startup.id"), ("api.startup.id", 443))
        self.assertEqual(parse_tls_target("api.startup.id:8443"), ("api.startup.id", 8443))
        self.assertEqual(parse_tls_target("https://app.startup.id/health"), ("app.startup.id", 443))
        self.assertEqual(parse_tls_target("https://app.startup.id:9443"), ("app.startup.id", 9443))

    def test_offline_config_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_text(
                "\n".join(
                    [
                        "NODE_TLS_REJECT_UNAUTHORIZED=0",
                        "DATABASE_URL=postgres://app:pw@db.prod.local:5432/core?sslmode=disable",
                        "WEBHOOK_URL=http://payments.partner.id/callback",
                        "LOCAL_URL=http://localhost:8080/health",
                    ]
                ),
                encoding="utf-8",
            )
            (root / "nginx.conf").write_text(
                "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n",
                encoding="utf-8",
            )
            (root / "client.py").write_text(
                'import requests\nrequests.get("https://api.example.com", verify=False)\n',
                encoding="utf-8",
            )

            findings, scanned, _ = run_tls_audit(root, AuditConfig(target_path=str(root)))
            self.assertEqual(scanned, 3)
            ids = [f.control_id for f in findings]
            self.assertIn("TLS-001", ids)
            self.assertIn("TLS-002", ids)
            self.assertIn("TLS-003", ids)
            self.assertIn("TLS-004", ids)
            # Localhost HTTP URL must not trigger TLS-004
            http_evidences = [f.evidence for f in findings if f.control_id == "TLS-004"]
            self.assertEqual(http_evidences, ["http://payments.partner.id"])

    def test_live_tls_valid_and_expiring(self) -> None:
        future_date = (datetime.now(timezone.utc) + timedelta(days=90)).strftime(
            "%b %d %H:%M:%S %Y GMT"
        )
        soon_date = (datetime.now(timezone.utc) + timedelta(days=10)).strftime(
            "%b %d %H:%M:%S %Y GMT"
        )

        mock_tls_sock = MagicMock()
        mock_tls_sock.__enter__.return_value = mock_tls_sock
        mock_tls_sock.version.return_value = "TLSv1.3"
        mock_tls_sock.getpeercert.return_value = {"notAfter": future_date}

        mock_ctx = MagicMock()
        mock_ctx.wrap_socket.return_value = mock_tls_sock

        mock_sock = MagicMock()
        mock_sock.__enter__.return_value = mock_sock

        with (
            patch("cyber_audit.checks.tls_audit.socket.create_connection", return_value=mock_sock),
            patch("cyber_audit.checks.tls_audit.ssl.create_default_context", return_value=mock_ctx),
        ):
            self.assertEqual(check_live_tls_endpoint("api.example.id"), [])

            # Certificate expiring soon triggers MEDIUM warning
            mock_tls_sock.getpeercert.return_value = {"notAfter": soon_date}
            warn_findings = check_live_tls_endpoint("api.example.id", expiry_warn_days=30)
            self.assertEqual(len(warn_findings), 1)
            self.assertEqual(warn_findings[0].severity, Severity.MEDIUM)

            # Weak protocol triggers HIGH
            mock_tls_sock.getpeercert.return_value = {"notAfter": future_date}
            mock_tls_sock.version.return_value = "TLSv1.1"
            proto_findings = check_live_tls_endpoint("api.example.id")
            self.assertEqual(len(proto_findings), 1)
            self.assertEqual(proto_findings[0].severity, Severity.HIGH)

    def test_live_tls_cert_verification_error(self) -> None:
        mock_sock = MagicMock()
        mock_sock.__enter__.return_value = mock_sock
        mock_ctx = MagicMock()
        err = ssl.SSLCertVerificationError("self-signed certificate")
        err.verify_message = "self-signed certificate"
        mock_ctx.wrap_socket.side_effect = err

        with (
            patch("cyber_audit.checks.tls_audit.socket.create_connection", return_value=mock_sock),
            patch("cyber_audit.checks.tls_audit.ssl.create_default_context", return_value=mock_ctx),
        ):
            findings = check_live_tls_endpoint("badcert.example.id")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].control_id, "TLS-005")
            self.assertEqual(findings[0].severity, Severity.CRITICAL)


if __name__ == "__main__":
    unittest.main()
