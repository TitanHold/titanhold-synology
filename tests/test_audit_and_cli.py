"""Unit tests for audit invariants (UNKNOWN != HEALTHY), HTML escaping, and unified CLI."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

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

    def test_cli_missing_explicit_env_file_and_no_env_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does-not-exist.env"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main(["health-check", "--env-file", str(missing)])
            self.assertEqual(rc, 1)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["status"], "error")
            self.assertIn("not found", payload["error"].lower())

            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc_mcp = cli_main(["mcp", "--env-file", str(missing)])
            self.assertEqual(rc_mcp, 2)
            self.assertIn("not found", err_buf.getvalue().lower())

            cwd_env = Path(tmp) / ".env"
            cwd_env.write_text("SYNO_URL=https://cwd-hijack.example:5001\n", encoding="utf-8")
            cwd_env.chmod(0o600)
            old_cwd = os.getcwd()
            try:
                os.chdir(tmp)
                with patch.dict(os.environ, {}, clear=True):
                    out = io.StringIO()
                    with contextlib.redirect_stdout(out):
                        rc_no_env = cli_main(["health-check", "--no-env-file"])
                    self.assertEqual(rc_no_env, 0)
                    info = json.loads(out.getvalue())
                    self.assertIsNone(info["config"]["url"])
            finally:
                os.chdir(old_cwd)

    def test_cli_audit_fail_on_thresholds(self) -> None:
        cases = [
            ({"PASS": 3, "WARN": 0, "FAIL": 0, "UNKNOWN": 0}, {"never": 0, "fail": 0, "warn": 0, "unknown": 0}),
            ({"PASS": 2, "WARN": 0, "FAIL": 0, "UNKNOWN": 1}, {"never": 0, "fail": 0, "warn": 0, "unknown": 1}),
            ({"PASS": 2, "WARN": 1, "FAIL": 0, "UNKNOWN": 0}, {"never": 0, "fail": 0, "warn": 1, "unknown": 1}),
            ({"PASS": 1, "WARN": 0, "FAIL": 1, "UNKNOWN": 0}, {"never": 0, "fail": 1, "warn": 1, "unknown": 1}),
        ]
        for summary, expected in cases:
            fake_report = {
                "generated_at": "2026-12-23T00:00:00Z",
                "target_url": "https://127.0.0.1:5001",
                "summary": summary,
                "checks": [],
            }
            for mode, want_rc in expected.items():
                out = io.StringIO()
                with (
                    patch("syno.cli.run_audit", return_value=fake_report),
                    patch.dict(os.environ, {}, clear=True),
                    contextlib.redirect_stdout(out),
                ):
                    rc = cli_main(
                        ["audit", "--no-env-file", "--url", "https://127.0.0.1:5001", "--format", "json", "--fail-on", mode]
                    )
                self.assertEqual(rc, want_rc, msg=f"summary={summary}, fail_on={mode}")
                self.assertEqual(json.loads(out.getvalue())["summary"], summary)

    def test_cli_inventory_table_includes_storage_summary(self) -> None:
        class _FakeClient:
            def __init__(self, cfg):
                self.cfg = cfg

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return None

            def _known_secrets(self):
                return ()

            def call(self, api, method, version=None):
                return {
                    "SYNO.DSM.Info": {"model": "DS923+", "version_string": "DSM 7.2.2"},
                    "SYNO.Storage.CGI.Storage": {
                        "storagePools": [{"id": "reuse_1"}],
                        "volumes": [{"id": "volume_1"}],
                        "disks": [{"id": "sata1"}, {"id": "sata2"}],
                    },
                    "SYNO.Core.Share": {"shares": [{"name": "docs"}]},
                    "SYNO.Core.Package": {"packages": [{"id": "HyperBackup"}]},
                    "SYNO.Docker.Container": {"containers": []},
                }[api]

        out = io.StringIO()
        with (
            patch("syno.cli.SynologyClient", _FakeClient),
            patch.dict(os.environ, {}, clear=True),
            contextlib.redirect_stdout(out),
        ):
            rc = cli_main(["inventory", "--no-env-file", "--url", "https://127.0.0.1:5001", "--format", "table"])
        self.assertEqual(rc, 0)
        text = out.getvalue()
        self.assertIn("storage: 1 pool(s), 1 volume(s), 2 disk(s)", text)
        self.assertIn("shares: 1 item(s)", text)

    def test_cli_inventory_table_reports_dsm_info_unavailable(self) -> None:
        from syno.client import SynologyError

        class _FailDsmInfoClient:
            def __init__(self, cfg):
                self.cfg = cfg

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return None

            def _known_secrets(self):
                return ()

            def call(self, api, method, version=None):
                if api == "SYNO.DSM.Info":
                    raise SynologyError("permission denied")
                return {}

        out = io.StringIO()
        with (
            patch("syno.cli.SynologyClient", _FailDsmInfoClient),
            patch.dict(os.environ, {}, clear=True),
            contextlib.redirect_stdout(out),
        ):
            rc = cli_main(["inventory", "--no-env-file", "--url", "https://127.0.0.1:5001", "--format", "table"])
        self.assertEqual(rc, 0)
        self.assertIn("dsm_info: UNKNOWN (permission denied)", out.getvalue())
