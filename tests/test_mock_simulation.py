"""Comprehensive simulation tests covering all 28 SYNO.* APIs, 7 scenarios, CLI & MCP subprocesses."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from syno.audit import run_audit
from syno.catalog import list_apis
from syno.client import SynologyClient, SynologyReadOnlyError
from syno.config import SynologyConfig
from syno.mock_server import MockSynologyServer, MockSynologyState, run_self_test


class TestMockSimulation(unittest.TestCase):
    def test_self_test_covers_all_28_apis_and_7_scenarios(self) -> None:
        res = run_self_test()
        self.assertEqual(res["status"], "ok")
        self.assertGreaterEqual(res["checked_read_apis"], 26)
        self.assertEqual(res["scenarios"]["healthy"]["FAIL"], 0)
        self.assertEqual(res["scenarios"]["healthy"]["UNKNOWN"], 0)
        self.assertGreaterEqual(res["scenarios"]["degraded"]["FAIL"], 3)
        self.assertGreaterEqual(res["scenarios"]["backup-failed"]["FAIL"], 1)
        self.assertGreaterEqual(res["scenarios"]["backup-failed"]["WARN"], 1)
        self.assertGreaterEqual(res["scenarios"]["security-gaps"]["FAIL"], 1)
        self.assertGreaterEqual(res["scenarios"]["security-gaps"]["WARN"], 1)
        self.assertGreaterEqual(res["scenarios"]["least-privilege"]["UNKNOWN"], 4)
        self.assertEqual(res["scenarios"]["rate-limited"]["FAIL"], 0)

    def test_stateful_mutations_and_version_checks(self) -> None:
        state = MockSynologyState(scenario="healthy")
        with MockSynologyServer(state=state) as srv:
            cfg = SynologyConfig(
                url=srv.url,
                username=state.username,
                password=state.password,
                ca_bundle=str(srv.cert_path),
                allow_writes=True,
            )
            with SynologyClient(cfg) as client:
                # Version out of range returns 104
                with self.assertRaises(Exception) as ver_ctx:
                    client.call("SYNO.DSM.Info", "getinfo", version=99)
                self.assertEqual(getattr(ver_ctx.exception, "code", None), 104)

                # Create & list & delete folder in FileStation
                created = client.call(
                    "SYNO.FileStation.CreateFolder",
                    "create",
                    params={"folder_path": json.dumps("/backups"), "name": json.dumps("sim-test")},
                    http_method="POST",
                    confirm_write=True,
                )
                self.assertEqual(created["folders"][0]["path"], "/backups/sim-test")
                listed = client.call("SYNO.FileStation.List", "list", params={"folder_path": "/backups"})
                self.assertTrue(any(f["name"] == "sim-test" for f in listed["files"]))
                client.call(
                    "SYNO.FileStation.Delete",
                    "start",
                    params={"path": json.dumps("/backups/sim-test")},
                    http_method="POST",
                    confirm_write=True,
                )

                # Container stop -> verify -> start
                client.call("SYNO.Docker.Container", "stop", params={"name": "metrics"}, http_method="POST", confirm_write=True)
                cont = client.call("SYNO.Docker.Container", "get", params={"name": "metrics"})
                self.assertEqual(cont["status"], "stopped")
                client.call("SYNO.Docker.Container", "start", params={"name": "metrics"}, http_method="POST", confirm_write=True)

                # Read-only block still rejects non-allowlisted method without confirm_write
                with self.assertRaises(SynologyReadOnlyError):
                    client.call("SYNO.Docker.Container", "restart", params={"name": "metrics"}, confirm_write=False)

                # Snapshot create & lock
                snap = client.call(
                    "SYNO.DisasterRecovery.Snapshot",
                    "create",
                    params={"share": "backups"},
                    http_method="POST",
                    confirm_write=True,
                )
                locked = client.call(
                    "SYNO.DisasterRecovery.Snapshot",
                    "lock",
                    params={"id": snap["id"]},
                    http_method="POST",
                    confirm_write=True,
                )
                self.assertTrue(locked["locked"])
                self.assertGreaterEqual(len(state.write_events), 5)

    def test_cli_and_mcp_subprocesses_against_real_tls_simulator(self) -> None:
        state = MockSynologyState(scenario="degraded")
        with tempfile.TemporaryDirectory() as tmp:
            cert_copy = Path(tmp) / "nas.pem"
            html_out = Path(tmp) / "audit.html"
            with MockSynologyServer(state=state, cert_out=cert_copy) as srv:
                env = {
                    **os.environ,
                    "SYNO_URL": srv.url,
                    "SYNO_USERNAME": state.username,
                    "SYNO_PASSWORD": state.password,
                    "SYNO_CA_BUNDLE": str(cert_copy),
                    "SYNO_MCP_ALLOW_WRITES": "0",
                    "PYTHONUTF8": "1",
                }
                # 1. syno_health_check.py --online
                hc = subprocess.run(
                    [sys.executable, str(ROOT / "scripts" / "syno_health_check.py"), "--env-file", "/nonexistent", "--online"],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(hc.returncode, 0, msg=hc.stdout + hc.stderr)
                self.assertEqual(json.loads(hc.stdout)["status"], "ok")

                # 2. syno_inventory.py --format json
                inv = subprocess.run(
                    [sys.executable, str(ROOT / "scripts" / "syno_inventory.py"), "--env-file", "/nonexistent", "--format", "json"],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(inv.returncode, 0, msg=inv.stdout + inv.stderr)
                inv_data = json.loads(inv.stdout)
                self.assertEqual(inv_data["dsm_info"]["temperature"], 68)

                # 3. syno_audit.py --format json --html-out
                aud = subprocess.run(
                    [
                        sys.executable,
                        str(ROOT / "scripts" / "syno_audit.py"),
                        "--env-file",
                        "/nonexistent",
                        "--format",
                        "json",
                        "--html-out",
                        str(html_out),
                    ],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(aud.returncode, 0, msg=aud.stdout + aud.stderr)
                report = json.loads(aud.stdout)
                self.assertGreaterEqual(report["summary"]["FAIL"], 3)
                self.assertTrue(html_out.is_file())

                # 4. syno_mcp_server.py real-TLS syno_execute (read allowed, write blocked)
                reqs = "\n".join(
                    [
                        json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": 1,
                                "method": "tools/call",
                                "params": {"name": "syno_execute", "arguments": {"api": "SYNO.DSM.Info", "method": "getinfo", "version": 2}},
                            }
                        ),
                        json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": 2,
                                "method": "tools/call",
                                "params": {
                                    "name": "syno_execute",
                                    "arguments": {"api": "SYNO.Core.Package", "method": "stop", "params": {"id": "HyperBackup"}, "confirm_write": True},
                                },
                            }
                        ),
                    ]
                ) + "\n"
                mcp = subprocess.run(
                    [sys.executable, str(ROOT / "scripts" / "syno_mcp_server.py")],
                    env=env,
                    input=reqs,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(mcp.returncode, 0, msg=mcp.stderr)
                lines = [json.loads(line) for line in mcp.stdout.strip().splitlines()]
                self.assertFalse(lines[0]["result"]["isError"])
                self.assertTrue(lines[1]["result"]["isError"])

                # 5. curl.sh snippet works against real TLS cert when curl + sh exist
                if os.name != "nt" and shutil.which("sh") and shutil.which("curl"):
                    curl_res = subprocess.run(
                        ["sh", str(ROOT / "scripts" / "snippets" / "curl.sh")],
                        env=env,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(curl_res.returncode, 0, msg=curl_res.stderr)
                    self.assertTrue(json.loads(curl_res.stdout)["success"])
