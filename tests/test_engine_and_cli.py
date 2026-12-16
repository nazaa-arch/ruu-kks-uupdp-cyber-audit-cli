"""End-to-end tests for audit engine, scoring, config loading, and CLI."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from cyber_audit import cli
from cyber_audit.engine import run_audit
from cyber_audit.models import AuditConfig


class TestEngineAndCli(unittest.TestCase):
    def test_cli_scan_json_and_fail_threshold(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_text("NODE_TLS_REJECT_UNAUTHORIZED=0\n", encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                exit_code = cli.main(
                    ["scan", str(root), "--format", "json", "--fail-on", "high"]
                )
            self.assertEqual(exit_code, 1)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["readiness_tier"], "NEEDS_WORK")
            self.assertGreater(payload["severity_counts"]["critical"], 0)

            # Adding multiple critical/high issues drops score below 65 -> CRITICAL
            (root / ".env").write_text(
                "NODE_TLS_REJECT_UNAUTHORIZED=0\n"
                "PYTHONHTTPSVERIFY=0\n"
                "DATABASE_URL=postgres://app:secret999@db:5432/prod?sslmode=disable\n"
                "AWS_KEY=" + "AKIA" + "1234567890ABCDEF\n",
                encoding="utf-8",
            )
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                exit_code2 = cli.main(["scan", str(root), "--format", "json"])
            self.assertEqual(exit_code2, 1)
            payload2 = json.loads(buf2.getvalue())
            self.assertEqual(payload2["readiness_tier"], "CRITICAL")

    def test_cli_init_config_and_clean_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".gitignore").write_text(".env\n.env.*\n*.key\n*.pem\n", encoding="utf-8")
            (root / "logging.json").write_text('{"audit_log": true}\n', encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                init_code = cli.main(["init-config", str(root), "--with-runbook"])
            self.assertEqual(init_code, 0)
            self.assertTrue((root / ".cyberaudit.json").is_file())
            self.assertTrue((root / "docs" / "INCIDENT_RESPONSE.md").is_file())

            out_md = root / "reports" / "audit.md"
            scan_code = cli.main(
                [
                    "scan",
                    str(root),
                    "--format",
                    "markdown",
                    "--output",
                    str(out_md),
                    "--min-score",
                    "90",
                ]
            )
            self.assertEqual(scan_code, 0)
            md_text = out_md.read_text(encoding="utf-8")
            self.assertIn("READY", md_text)
            self.assertIn("100/100", md_text)

    def test_cli_list_controls_json(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli.main(["list-controls", "--format", "json"])
        self.assertEqual(code, 0)
        controls = json.loads(buf.getvalue())
        self.assertGreaterEqual(len(controls), 12)
        ids = {c["control_id"] for c in controls}
        self.assertTrue({"TLS-001", "SEC-001", "INC-001"}.issubset(ids))

    def test_invalid_target_path_returns_error(self) -> None:
        with self.assertRaises(FileNotFoundError):
            run_audit(AuditConfig(target_path="Z:/nonexistent_cyber_audit_dir_12345"))


if __name__ == "__main__":
    unittest.main()
