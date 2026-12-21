"""Unit tests for audit invariants (UNKNOWN != HEALTHY), HTML escaping, and unified CLI."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from syno.audit import render_audit_html, render_audit_table
from syno.cli import main as cli_main


class TestAuditAndCli(unittest.TestCase):
    def test_render_audit_html_escapes_untrusted_text(self) -> None:
        report = {
            "generated_at": "2026-12-21T00:00:00Z",
            "target_url": "https://nas.example/<script>alert(1)</script>",
            "summary": {"PASS": 0, "WARN": 0, "FAIL": 0, "UNKNOWN": 1},
            "checks": [
                {
                    "id": "sec-autoblock",
                    "category": "security",
                    "title": "Auto Block",
                    "status": "UNKNOWN",
                    "detail": "<img src=x onerror=alert(1)>",
                    "remediation": "",
                }
            ],
        }
        rendered = render_audit_html(report)
        self.assertNotIn("<script>alert(1)</script>", rendered)
        self.assertNotIn("<img src=x", rendered)
        self.assertIn("&lt;script&gt;", rendered)
        self.assertIn("UNKNOWN", render_audit_table(report))

    def test_cli_offline_subcommands(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli_main(["--help"])
        self.assertEqual(rc, 0)
        self.assertIn("health-check", buf.getvalue())

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli_main(["search", "--query", "snapshot"])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertTrue(any(r["api"] == "SYNO.DisasterRecovery.Snapshot" for r in payload["results"]))
