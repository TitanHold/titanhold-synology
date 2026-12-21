"""Real-TLS loopback E2E tests against MockSynologyServer."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from syno.audit import run_audit
from syno.client import SynologyApiError, SynologyClient, SynologyReadOnlyError
from syno.config import SynologyConfig
from syno.mock_server import MockSynologyServer, MockSynologyState


class TestMockLabE2E(unittest.TestCase):
    def test_default_tls_rejects_self_signed_and_ca_bundle_succeeds(self) -> None:
        with MockSynologyServer() as srv:
            # 1. Default strict TLS MUST reject self-signed loopback cert
            unpinned_cfg = SynologyConfig(url=srv.url)
            with SynologyClient(unpinned_cfg) as client:
                with self.assertRaises(SynologyApiError):
                    client.call("SYNO.API.Info", "query", params={"query": "all"})

            # 2. Pinned CA bundle succeeds with login, inventory, audit, and logout
            cfg = SynologyConfig(
                url=srv.url,
                username=srv.state.username,
                password=srv.state.password,
                ca_bundle=str(srv.cert_path),
            )
            with SynologyClient(cfg) as client:
                self.assertTrue(client.authenticated)
                info = client.call("SYNO.DSM.Info", "getinfo", version=2)
                self.assertEqual(info["model"], "DS923+ (MOCK)")
                report = run_audit(client)
                self.assertEqual(report["summary"]["FAIL"], 0)
                self.assertEqual(report["summary"]["UNKNOWN"], 0)
                self.assertGreaterEqual(report["summary"]["PASS"], 6)
            self.assertEqual(len(srv.state.sessions), 0)

    def test_audit_preserves_unknown_on_permission_denied(self) -> None:
        state = MockSynologyState()
        state.omit_security_checks = True
        with MockSynologyServer(state=state) as srv:
            cfg = SynologyConfig(
                url=srv.url,
                username=state.username,
                password=state.password,
                ca_bundle=str(srv.cert_path),
            )
            with SynologyClient(cfg) as client:
                report = run_audit(client)
            by_id = {c["id"]: c["status"] for c in report["checks"]}
            self.assertEqual(by_id["sec-autoblock"], "UNKNOWN")
            self.assertEqual(by_id["sec-firewall"], "UNKNOWN")
            self.assertEqual(by_id["storage-pools"], "UNKNOWN")
            self.assertEqual(by_id["storage-smart"], "UNKNOWN")
            self.assertEqual(report["summary"]["UNKNOWN"], 4)

    def test_otp_required_and_dual_lock_writes(self) -> None:
        state = MockSynologyState(otp_required=True)
        with MockSynologyServer(state=state) as srv:
            no_otp = SynologyConfig(
                url=srv.url,
                username=state.username,
                password=state.password,
                ca_bundle=str(srv.cert_path),
            )
            with self.assertRaises(SynologyApiError) as ctx:
                SynologyClient(no_otp).login()
            self.assertEqual(ctx.exception.code, 403)

            with_otp_ro = SynologyConfig(
                url=srv.url,
                username=state.username,
                password=state.password,
                otp_code=state.valid_otp,
                ca_bundle=str(srv.cert_path),
                allow_writes=False,
            )
            with SynologyClient(with_otp_ro) as client:
                with self.assertRaises(SynologyReadOnlyError):
                    client.call("SYNO.Core.Package", "stop", params={"id": "HyperBackup"}, confirm_write=True)
            self.assertEqual(len(state.write_events), 0)

            with_otp_rw = SynologyConfig(
                url=srv.url,
                username=state.username,
                password=state.password,
                otp_code=state.valid_otp,
                ca_bundle=str(srv.cert_path),
                allow_writes=True,
            )
            with SynologyClient(with_otp_rw) as client:
                res = client.call(
                    "SYNO.Core.Package",
                    "stop",
                    params={"id": "HyperBackup"},
                    http_method="POST",
                    confirm_write=True,
                )
                self.assertEqual(res["id"], "HyperBackup")
            self.assertEqual(len(state.write_events), 1)
