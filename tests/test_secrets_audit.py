"""Unit tests for secrets and credential exposure checks."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from cyber_audit.checks.secrets_audit import run_secrets_audit
from cyber_audit.models import AuditConfig


class TestSecretsAudit(unittest.TestCase):
    def test_detects_private_key_tokens_and_hardcoded_secrets(self) -> None:
        fake_aws = "AKIA" + "1234567890ABCDEF"
        fake_gh = "ghp_" + "a" * 36
        fake_pem = "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n"

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".gitignore").write_text("node_modules/\n", encoding="utf-8")
            (root / "deploy.key").write_text(fake_pem, encoding="utf-8")
            (root / "settings.py").write_text(
                "\n".join(
                    [
                        f'AWS_ACCESS_KEY_ID = "{fake_aws}"',
                        f'GITHUB_TOKEN = "{fake_gh}"',
                        'JWT_SECRET = "super_secret_prod_signing_value_99"',
                        'DB_URI = "postgres://admin:RealPass987!@db.internal:5432/app"',
                    ]
                ),
                encoding="utf-8",
            )

            findings, _, _ = run_secrets_audit(root, AuditConfig(target_path=str(root)))
            ids = {f.control_id for f in findings}
            self.assertIn("SEC-001", ids)
            self.assertIn("SEC-002", ids)
            self.assertIn("SEC-003", ids)
            self.assertIn("SEC-004", ids)

            # Ensure raw secret values are masked in evidence
            combined_evidence = " ".join(f.evidence or "" for f in findings)
            self.assertNotIn(fake_aws, combined_evidence)
            self.assertNotIn(fake_gh, combined_evidence)
            self.assertNotIn("RealPass987!", combined_evidence)

    def test_ignores_placeholders_and_example_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".gitignore").write_text(".env\n.env.*\n*.pem\n*.key\n", encoding="utf-8")
            (root / ".env.example").write_text(
                "JWT_SECRET=real_looking_example_value_12345\nDB_PASSWORD=example_pass_123\n",
                encoding="utf-8",
            )
            (root / "config.py").write_text(
                "\n".join(
                    [
                        'JWT_SECRET = "${JWT_SECRET}"',
                        'API_KEY = "your_api_key"',
                        'DB_PASSWORD = os.environ["DB_PASSWORD"]',
                    ]
                ),
                encoding="utf-8",
            )

            findings, _, _ = run_secrets_audit(root, AuditConfig(target_path=str(root)))
            self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
