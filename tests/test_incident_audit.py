"""Unit tests for incident response and audit logging checks."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from cyber_audit.checks.incident_audit import run_incident_audit
from cyber_audit.models import AuditConfig


class TestIncidentAudit(unittest.TestCase):
    def test_missing_docs_and_logging(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("print('hello startup')\n", encoding="utf-8")

            findings, _, _ = run_incident_audit(root, AuditConfig(target_path=str(root)))
            ids = {f.control_id for f in findings}
            self.assertIn("INC-001", ids)
            self.assertIn("INC-003", ids)

    def test_incomplete_incident_doc_and_log_pii_leak(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "SECURITY.md").write_text(
                "# Security Policy\nPlease email security@startup.id for bugs.\n",
                encoding="utf-8",
            )
            (root / "app.py").write_text(
                "import logging\n"
                "logging.basicConfig(level=logging.INFO)\n"
                "logger = logging.getLogger(__name__)\n"
                "logger.info('login failed for password=%s', password)\n",
                encoding="utf-8",
            )
            (root / "auth.log").write_text(
                "2026-12-16 INFO user=andi nik=3273011234560001\n"
                "2026-12-16 WARN Authorization: Bearer secret_token_abc123\n",
                encoding="utf-8",
            )

            findings, _, _ = run_incident_audit(root, AuditConfig(target_path=str(root)))
            ids = [f.control_id for f in findings]
            self.assertIn("INC-002", ids)
            self.assertNotIn("INC-003", ids)
            self.assertGreaterEqual(ids.count("INC-004"), 2)

            evidence_text = " ".join(f.evidence or "" for f in findings)
            self.assertNotIn("3273011234560001", evidence_text)
            self.assertNotIn("secret_token_abc123", evidence_text)

    def test_compliant_incident_docs_and_logging(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs").mkdir()
            (root / "docs" / "INCIDENT_RESPONSE.md").write_text(
                "# Incident Response\n"
                "- DPO / PIC: dpo@startup.id\n"
                "- Notification SLA: 3x24 jam sesuai UU PDP Pasal 46\n"
                "- Escalation: BSSN / CSIRT koordinasi insiden\n",
                encoding="utf-8",
            )
            (root / "logging.json").write_text('{"retention_days": 180}\n', encoding="utf-8")

            findings, _, _ = run_incident_audit(root, AuditConfig(target_path=str(root)))
            self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
