"""Regression tests for P0 and P1 security, lifecycle, and reliability fixes."""

from __future__ import annotations

import contextlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from syno.audit import render_audit_html, run_audit
from syno.cli import cmd_mock_server, cmd_request
from syno.client import (
    SynologyApiError,
    SynologyClient,
    SynologyReadOnlyError,
    redact_data,
    redact_text,
)
from syno.config import SynologyConfig, is_private_or_lan_host, load_config, validate_base_url
from syno.mcp_server import MAX_LINE_BYTES, handle_jsonrpc_message, serve_stdio
from syno.mock_server import MockSynologyServer, MockSynologyState, _MAX_REQUEST_LOG, generate_self_signed_cert


class _StubAuditClient:
    def __init__(self, responses: dict[tuple[str, str], dict]) -> None:
        self.config = SynologyConfig(url="https://127.0.0.1:5001")
        self._responses = responses

    def call(self, api: str, method: str, **kwargs):
        return self._responses[(api, method)]


class TestP0SecurityRegressions(unittest.TestCase):
    def test_p0_1_mcp_strict_types_unknown_args_oversized_line_and_error_boundary(self) -> None:
        cfg = SynologyConfig(url="", allow_writes=True)

        # bool coercion bypass must be blocked
        for bad_bool in ("false", "0", 1, [], None):
            resp = handle_jsonrpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "syno_execute",
                        "arguments": {"api": "SYNO.Core.System", "method": "reboot", "confirm_write": bad_bool},
                    },
                },
                cfg,
            )
            assert resp is not None
            self.assertTrue(resp["result"]["isError"])
            self.assertIn("boolean", resp["result"]["content"][0]["text"])

        # syno_search strict types and additionalProperties: false
        for bad_args in (
            {"limit": "abc"},
            {"limit": 0},
            {"limit": 51},
            {"limit": True},
            {"category": 5},
            {"official_only": "false"},
            {"detail": 1},
            {"unexpected": "value"},
        ):
            resp = handle_jsonrpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "syno_search", "arguments": bad_args},
                },
                cfg,
            )
            assert resp is not None
            self.assertTrue(resp["result"]["isError"], msg=f"Should reject {bad_args!r}")

        # syno_execute bad version / unknown args
        for bad_args in (
            {"api": "SYNO.DSM.Info", "method": "getinfo", "version": []},
            {"api": "SYNO.DSM.Info", "method": "getinfo", "version": True},
            {"api": "SYNO.DSM.Info", "method": "getinfo", "version": 0},
            {"api": "SYNO.DSM.Info", "method": "getinfo", "version": 21},
            {"api": "SYNO.DSM.Info", "method": "getinfo", "extra_field": 1},
            {"api": "SYNO.DSM.Info", "method": "getinfo", "http_method": "DELETE"},
        ):
            resp = handle_jsonrpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "syno_execute", "arguments": bad_args},
                },
                cfg,
            )
            assert resp is not None
            self.assertTrue(resp["result"]["isError"], msg=f"Should reject {bad_args!r}")

        # Oversized stdin line rejected without killing loop or breaking next valid line
        oversized = b'{"jsonrpc":"2.0","id":9,"method":"ping","pad":"' + (b"a" * (MAX_LINE_BYTES + 100)) + b'"}\n'
        valid = b'{"jsonrpc":"2.0","id":10,"method":"ping"}\n'
        stdout = io.BytesIO()
        rc = serve_stdio(SynologyConfig(), stdin=io.BytesIO(oversized + valid), stdout=stdout)
        self.assertEqual(rc, 0)
        lines = [json.loads(line) for line in stdout.getvalue().decode("ascii").splitlines()]
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0]["error"]["code"], -32600)
        self.assertEqual(lines[1]["id"], 10)
        self.assertEqual(lines[1]["result"], {})

        # Unhandled exception in dispatch returns redacted JSON-RPC -32603 instead of crashing serve_stdio
        secret_cfg = SynologyConfig(password="SuperSecretBoom99")
        with patch("syno.mcp_server.handle_jsonrpc_message", side_effect=RuntimeError("boom SuperSecretBoom99")):
            stdout = io.BytesIO()
            rc = serve_stdio(secret_cfg, stdin=io.BytesIO(valid), stdout=stdout)
        self.assertEqual(rc, 0)
        err_line = json.loads(stdout.getvalue().decode("ascii").strip())
        self.assertEqual(err_line["error"]["code"], -32603)
        self.assertNotIn("SuperSecretBoom99", err_line["error"]["message"])
        self.assertIn("[REDACTED]", err_line["error"]["message"])

    def test_p0_2_redirect_and_proxy_blocked_prelogin_guard_cgi_lock_and_reserved_keys(self) -> None:
        # 1. Local TLS server that redirects every request with 302 to another local port
        hits_target: list[str] = []

        class _TargetHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args):
                return

            def do_POST(self):
                hits_target.append(self.headers.get("X-SYNO-TOKEN", ""))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"success": true, "data": {}}')

            def do_GET(self):
                self.do_POST()

        with tempfile.TemporaryDirectory() as tmp:
            cert, key = generate_self_signed_cert(Path(tmp))
            srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            srv_ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))

            target_srv = HTTPServer(("127.0.0.1", 0), _TargetHandler)
            target_port = target_srv.server_address[1]
            t_thread = threading.Thread(target=target_srv.serve_forever, daemon=True)
            t_thread.start()

            class _RedirHandler(BaseHTTPRequestHandler):
                def log_message(self, format: str, *args):
                    return

                def do_GET(self):
                    self.send_response(302)
                    self.send_header("Location", f"http://127.0.0.1:{target_port}/steal")
                    self.end_headers()

                def do_POST(self):
                    self.do_GET()

            redir_srv = HTTPServer(("127.0.0.1", 0), _RedirHandler)
            redir_srv.socket = srv_ctx.wrap_socket(redir_srv.socket, server_side=True)
            redir_port = redir_srv.server_address[1]
            r_thread = threading.Thread(target=redir_srv.serve_forever, daemon=True)
            r_thread.start()

            try:
                cfg = SynologyConfig(url=f"https://127.0.0.1:{redir_port}", ca_bundle=str(cert))
                client = SynologyClient(cfg)
                client._sid = "sid123456"
                client._syno_token = "tok123456"
                with patch.dict(os.environ, {"HTTPS_PROXY": "http://127.0.0.1:1", "HTTP_PROXY": "http://127.0.0.1:1"}):
                    with self.assertRaises(SynologyApiError) as ctx:
                        client.call("SYNO.DSM.Info", "getinfo", version=2)
                self.assertEqual(ctx.exception.http_status, 302)
                self.assertEqual(hits_target, [])
            finally:
                redir_srv.shutdown()
                redir_srv.server_close()
                target_srv.shutdown()
                target_srv.server_close()
                r_thread.join(timeout=2)
                t_thread.join(timeout=2)

        # 2. Pre-login guard, SYNO.API.Info skips login, cgi_path locked in read-only mode, case-insensitive reserved keys
        state = MockSynologyState(otp_required=True)
        with MockSynologyServer(state=state) as srv:
            cfg = SynologyConfig(
                url=srv.url,
                username=state.username,
                password=state.password,
                otp_code=state.valid_otp,
                ca_bundle=str(srv.cert_path),
                allow_writes=False,
            )
            # Blocked write via MCP must NOT call login()
            resp = handle_jsonrpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "syno_execute",
                        "arguments": {"api": "SYNO.Core.Package", "method": "stop", "confirm_write": True},
                    },
                },
                cfg,
            )
            assert resp is not None and resp["result"]["isError"]
            self.assertEqual(len(state.request_log), 0)

            # SYNO.API.Info via MCP skips login()
            resp_info = handle_jsonrpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "syno_execute",
                        "arguments": {"api": "SYNO.API.Info", "method": "query", "params": {"query": "SYNO.DSM.Info"}},
                    },
                },
                cfg,
            )
            assert resp_info is not None and not resp_info["result"]["isError"]
            self.assertFalse(any(r["api"] == "SYNO.API.Auth" for r in state.request_log))

            # cgi_path override blocked in read-only mode before login
            client = SynologyClient(cfg)
            with self.assertRaises(SynologyReadOnlyError):
                client.assert_call_allowed("SYNO.DSM.Info", "getinfo", cgi_path="other.cgi", confirm_write=False)

            # cmd_request also skips login on blocked write
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cmd_request(
                    [
                        "--no-env-file",
                        "--url",
                        srv.url,
                        "--ca-bundle",
                        str(srv.cert_path),
                        "--api",
                        "SYNO.Core.System",
                        "--method",
                        "reboot",
                    ]
                )
            self.assertEqual(rc, 1)
            self.assertIn("Blocked", buf.getvalue())
            self.assertFalse(any(r["api"] == "SYNO.API.Auth" for r in state.request_log))

            # Case-insensitive reserved keys filtered out
            captured: dict[str, object] = {}
            with SynologyClient(cfg) as authed:
                def _capture(cgi_path, params, **kwargs):
                    captured.update(params)
                    return {"success": True, "data": {}}

                with patch.object(authed, "_raw_request", side_effect=_capture):
                    authed.call(
                        "SYNO.DSM.Info",
                        "getinfo",
                        version=2,
                        params={"API": "EVIL", "Method": "reboot", "VERSION": 99, "_SID": "spoof", "extra": "ok"},
                    )
                self.assertEqual(captured["_sid"], authed._sid)
            self.assertEqual(captured["api"], "SYNO.DSM.Info")
            self.assertEqual(captured["method"], "getinfo")
            self.assertEqual(captured["version"], 2)
            self.assertEqual(captured["extra"], "ok")
            self.assertNotIn("API", captured)
            self.assertNotIn("Method", captured)
            self.assertNotIn("VERSION", captured)
            self.assertNotIn("_SID", captured)

    def test_p0_3_https_only_crlf_ports_and_lan_restricted_insecure_local(self) -> None:
        self.assertEqual(validate_base_url("http://127.0.0.1:5000"), "http://127.0.0.1:5000")
        self.assertEqual(validate_base_url("http://192.168.1.20:5000", allow_insecure_http=True), "http://192.168.1.20:5000")

        for bad in (
            "http://198.51.100.10:5000",
            "http://192.168.1.20:5000",
            "http://example.com:5000",
            "https://nas.local:5001/a\r\nb",
            "https://nas.local:5001\r\n",
            "https://nas.local:5001\t",
            "https://nas.local:5001\x00",
            "https://nas.local:5001 extra",
            "https://nas.local:99999",
            "https://nas.local:0",
            "https://nas.local:abc",
            "https://@nas.local:5001",
            "https://nas.local\\evil",
            "https://nas.local;param",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject {bad!r}"):
                validate_base_url(bad)

        # Even with allow_insecure_http=True, public/RFC5737 hosts MUST fail
        with self.assertRaises(ValueError):
            validate_base_url("http://198.51.100.10:5000", allow_insecure_http=True)
        with self.assertRaises(ValueError):
            validate_base_url("http://example.com:5000", allow_insecure_http=True)

        # is_private_or_lan_host allows LAN and rejects public/obfuscated hosts
        for lan in ("127.0.0.1", "10.1.2.3", "172.16.0.5", "192.168.1.10", "100.64.0.10", "nas", "nas.local", "nas.lan", "nas.home.arpa", "nas.internal"):
            self.assertTrue(is_private_or_lan_host(lan), msg=f"Expected LAN host: {lan}")
        for pub in ("198.51.100.10", "192.0.2.1", "8.8.8.8", "example.com", "my.synology.me", "box.quickconnect.to", "2130706433", "0x7f000001"):
            self.assertFalse(is_private_or_lan_host(pub), msg=f"Expected non-LAN host: {pub}")
            with self.assertRaises(ValueError):
                load_config(
                    env={"SYNO_URL": f"https://{pub}:5001", "SYNO_ALLOW_INSECURE_LOCAL": "1"},
                    auto_load_cwd_env=False,
                )
            with self.assertRaises(ValueError):
                SynologyClient(SynologyConfig(url=f"https://{pub}:5001", allow_insecure_local=True))

        # curl.sh rejects http://, query, UserInfo, control chars
        if os.name != "nt" and shutil.which("sh"):
            for bad_url in (
                "http://127.0.0.1:5000",
                "https://user:pass@127.0.0.1:5001",
                "https://127.0.0.1:5001?foo=bar",
                "https://127.0.0.1:5001\r\n",
            ):
                res = subprocess.run(
                    ["sh", str(ROOT / "scripts" / "snippets" / "curl.sh")],
                    env={**os.environ, "SYNO_URL": bad_url},
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 2, msg=f"curl.sh should reject {bad_url!r}: {res.stdout} {res.stderr}")

        # powershell.ps1 static hardening verification (PS 5.1/7+ compatible)
        ps = (ROOT / "scripts" / "snippets" / "powershell.ps1").read_text(encoding="utf-8")
        self.assertIn("-MaximumRedirection 0", ps)
        self.assertIn("$uri.Scheme -ne 'https'", ps)
        self.assertIn("UserInfo", ps)
        self.assertIn("Tls12", ps)
        self.assertNotIn("&&", ps)
        self.assertNotIn("??", ps)

    def test_p0_4_secret_redaction_and_repr(self) -> None:
        cfg = SynologyConfig(
            url="https://127.0.0.1:5001",
            username="admin",
            password="TopSecretPassword!",
            otp_code="654321",
            device_id="DeviceTokenXYZ",
        )
        rendered = repr(cfg)
        self.assertNotIn("TopSecretPassword!", rendered)
        self.assertNotIn("654321", rendered)
        self.assertNotIn("DeviceTokenXYZ", rendered)

        cases = (
            ("Cookie: id=MY_SID_TOKEN; did=MY_DID", ("MY_SID_TOKEN", "MY_DID")),
            ("Set-Cookie: id=MY_SID_TOKEN; Path=/; HttpOnly", ("MY_SID_TOKEN",)),
            ("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9", ("eyJhbGciOiJIUzI1NiJ9",)),
            ('{"sid": "MY_SID_TOKEN", "passwd": "secret123", "did": "MY_DID"}', ("MY_SID_TOKEN", "secret123", "MY_DID")),
            ('passwd="secret 123"', ("secret 123",)),
            ("url?data=p%26w%3Dsecret&short=xyz", ("p&w=secret",)),
            ("url?data=a+b%2Fc", ("a b/c",)),
            ("leak=abc", ("abc",)),
        )
        for text, secrets_list in cases:
            out = redact_text(text, secrets_list)
            for s in secrets_list:
                self.assertNotIn(s, out, msg=f"Secret {s!r} leaked in {out!r}")

        # Lowercase and mixed-case percent-encoded forms must also be redacted
        self.assertNotIn("p%26w%3dsecret", redact_text("err p%26w%3dsecret", ("p&w=secret",)))
        self.assertNotIn("p%26w%3Dsecret", redact_text("err p%26w%3Dsecret", ("p&w=secret",)))
        self.assertNotIn("a+b%2fc", redact_text("err a+b%2fc", ("a b/c",)))
        self.assertNotIn("a%20b%2fc", redact_text("err a%20b%2fc", ("a b/c",)))
        self.assertNotIn("a%20b%2Fc", redact_text("err a%20b%2Fc", ("a b/c",)))
        self.assertNotIn("p%26w%3dsecret", redact_text("err p%26w%3dsecret", ("p&w=secret",)).lower())

        nested = redact_data({"msg": "failed with p%26w%3dsecret", "nested": [{"msg": "tok=p&w=secret"}]}, ("p&w=secret",))
        self.assertNotIn("p&w=secret", json.dumps(nested))
        self.assertNotIn("p%26w%3dsecret", json.dumps(nested))
        self.assertNotIn("p%26w%3Dsecret", json.dumps(nested))

        err = SynologyApiError("bad secret p%26w%3Dsecret and p%26w%3dsecret", extra_secrets=("p&w=secret",))
        self.assertNotIn("p%26w%3Dsecret", str(err))
        self.assertNotIn("p%26w%3dsecret", str(err))

    def test_p0_5_cwd_dotenv_url_hijack_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, ".env").write_text("SYNO_URL=https://attacker.example:5001\n", encoding="utf-8")
            old_cwd = Path.cwd()
            try:
                os.chdir(tmp)
                with self.assertRaises(ValueError):
                    load_config(
                        env={"SYNO_USERNAME": "admin", "SYNO_PASSWORD": "pw"},
                        auto_load_cwd_env=True,
                    )
                # Explicit url_override or matching env SYNO_URL is allowed
                ok_cfg = load_config(
                    env={"SYNO_URL": "https://127.0.0.1:5001", "SYNO_USERNAME": "admin", "SYNO_PASSWORD": "pw"},
                    auto_load_cwd_env=True,
                )
                self.assertEqual(ok_cfg.url, "https://127.0.0.1:5001")
                ok_explicit = load_config(
                    env={"SYNO_USERNAME": "admin", "SYNO_PASSWORD": "pw"},
                    env_file=Path(tmp, ".env"),
                    auto_load_cwd_env=False,
                )
                self.assertEqual(ok_explicit.url, "https://attacker.example:5001")
            finally:
                os.chdir(old_cwd)


class TestP1LifecycleAndMonitoringRegressions(unittest.TestCase):
    def test_p1_6_audit_no_unknown_to_pass_and_html_csp(self) -> None:
        stub = _StubAuditClient(
            {
                ("SYNO.DSM.Info", "getinfo"): {},
                ("SYNO.Core.Security.AutoBlock", "get"): {"enable": True},
                ("SYNO.Core.Security.Firewall", "get"): {"enable": True},
                ("SYNO.Storage.CGI.Storage", "load_info"): {"storagePools": ["bad", {"id": "p1"}]},
                ("SYNO.Storage.CGI.Smart", "get_health"): {"disks": [{"id": "sata1", "status": ""}]},
                ("SYNO.Backup.Task", "list"): {"task_list": [None, {"name": "t1"}]},
                ("SYNO.DisasterRecovery.Snapshot", "list"): {"snapshots": ["bad"]},
            }
        )
        report = run_audit(stub)  # type: ignore[arg-type]
        by_id = {c["id"]: c["status"] for c in report["checks"]}
        self.assertEqual(by_id["dsm-info"], "UNKNOWN")
        self.assertEqual(by_id["storage-pools"], "UNKNOWN")
        self.assertEqual(by_id["storage-smart"], "UNKNOWN")
        self.assertEqual(by_id["backup-hyper"], "UNKNOWN")
        self.assertEqual(by_id["backup-snapshots"], "UNKNOWN")

        for bad_dsm in ({"temperature": True}, {"version_string": "DSM 7.2", "temperature": False}, {"version_string": "DSM 7.2"}, {"version_string": "DSM 7.2", "temperature": float("nan")}):
            stub._responses[("SYNO.DSM.Info", "getinfo")] = bad_dsm
            r = run_audit(stub)  # type: ignore[arg-type]
            self.assertEqual({c["id"]: c["status"] for c in r["checks"]}["dsm-info"], "UNKNOWN", msg=f"Failed for {bad_dsm!r}")

        rendered = render_audit_html(report)
        self.assertIn("http-equiv='Content-Security-Policy'", rendered)
        self.assertIn("default-src 'none'; style-src 'unsafe-inline'", rendered)

    def test_p1_7_mock_server_bounds_and_cmd_mock_server_loopback_no_secret_print(self) -> None:
        state = MockSynologyState()
        for i in range(_MAX_REQUEST_LOG + 25):
            state.handle_api("SYNO.API.Info", "query", {"query": "all", "version": str(i)}, {})
        self.assertEqual(len(state.request_log), _MAX_REQUEST_LOG)

        # Reject non-loopback host in cmd_mock_server
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            rc = cmd_mock_server(["--host", "0.0.0.0"])
        self.assertEqual(rc, 2)

        # Verify cmd_mock_server stdout omits plaintext password/OTP
        out_buf = io.StringIO()
        with patch("time.sleep", side_effect=KeyboardInterrupt):
            with contextlib.redirect_stdout(out_buf):
                rc = cmd_mock_server(["--port", "0", "--scenario", "otp-required", "--password", "SecretMockPw!"])
        self.assertEqual(rc, 0)
        self.assertNotIn("SecretMockPw!", out_buf.getvalue())
        self.assertNotIn("123456", out_buf.getvalue())
        parsed = json.loads(out_buf.getvalue().strip())
        self.assertTrue(parsed["password_set"])
        self.assertTrue(parsed["otp_required"])

        # Content-Length validation on MockSynologyServer
        with MockSynologyServer(state=state) as srv:
            import urllib.request
            import urllib.error

            ctx = ssl.create_default_context(cafile=str(srv.cert_path))
            req = urllib.request.Request(
                f"{srv.url}/webapi/entry.cgi",
                data=b"x=1",
                headers={"Content-Length": str(2 * 1024 * 1024)},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as http_ctx:
                urllib.request.urlopen(req, context=ctx, timeout=5)
            try:
                self.assertEqual(http_ctx.exception.code, 413)
            finally:
                http_ctx.exception.close()

    def test_p1_8_no_retry_for_login_or_mutations_and_post_default(self) -> None:
        calls: list[tuple[str, str]] = []

        class _FlakyHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0") or "0")
                _ = self.rfile.read(length)
                calls.append(("POST", self.path))
                self.send_response(503)
                self.end_headers()

            def do_GET(self):
                calls.append(("GET", self.path))
                self.send_response(503)
                self.end_headers()

        with tempfile.TemporaryDirectory() as tmp:
            cert, key = generate_self_signed_cert(Path(tmp))
            srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            srv_ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
            srv = HTTPServer(("127.0.0.1", 0), _FlakyHandler)
            srv.socket = srv_ctx.wrap_socket(srv.socket, server_side=True)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                cfg = SynologyConfig(
                    url=f"https://127.0.0.1:{port}",
                    username="admin",
                    password="pw",
                    ca_bundle=str(cert),
                    allow_writes=True,
                )
                client = SynologyClient(cfg)
                with self.assertRaises(SynologyApiError):
                    client.login()
                self.assertEqual(len(calls), 1)

                calls.clear()
                client._sid = "sid_post_check"
                with self.assertRaises(SynologyApiError):
                    client.call("SYNO.Core.Package", "stop", params={"id": "HyperBackup"}, confirm_write=True)
                self.assertEqual(len(calls), 1)
                self.assertEqual(calls[0][0], "POST")
                self.assertNotIn("_sid", calls[0][1])
                self.assertEqual(urlparse(calls[0][1]).query, "")
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=2)

    def test_p1_9_dsm_ash_scripts_syntax_and_tristate_behavior(self) -> None:
        sh_bin = shutil.which("sh")
        if os.name == "nt" or not sh_bin:
            self.skipTest("POSIX sh required")
        scripts = sorted(list((ROOT / "scripts" / "dsm").rglob("*.sh")) + list((ROOT / "scripts" / "snippets").glob("*.sh")))
        for script in scripts:
            syn = subprocess.run([sh_bin, "-n", str(script)], capture_output=True, text=True, check=False)
            self.assertEqual(syn.returncode, 0, msg=f"sh -n failed for {script}: {syn.stderr}")
            if shutil.which("dash"):
                dsyn = subprocess.run(["dash", "-n", str(script)], capture_output=True, text=True, check=False)
                self.assertEqual(dsyn.returncode, 0, msg=f"dash -n failed for {script}: {dsyn.stderr}")

        hb = ROOT / "scripts" / "dsm" / "backup" / "check_hyperbackup_status.sh"
        for bad_max in ("0", "00", "abc", "-1"):
            res = subprocess.run(
                [sh_bin, str(hb)],
                env={**os.environ, "MAX_LINES": bad_max},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 2, msg=f"Expected exit 2 for MAX_LINES={bad_max!r}")

        # Missing DSM diagnostic tools return exit 3 (UNKNOWN), never 0 or 127
        with tempfile.TemporaryDirectory() as empty_bin:
            posix_utils = (
                "cat",
                "grep",
                "printf",
                "tr",
                "sed",
                "head",
                "tail",
                "awk",
                "cut",
                "wc",
                "sort",
                "uname",
                "df",
                "uptime",
                "free",
            )
            for tool in posix_utils:
                p = shutil.which(tool)
                if p:
                    target = Path(empty_bin) / tool
                    if not target.exists():
                        target.symlink_to(p)

            for rel_script in (
                "scripts/dsm/containers/get_container_status.sh",
                "scripts/dsm/diagnostics/get_storage_smart_summary.sh",
                "scripts/dsm/security/check_dsm_exposure.sh",
            ):
                res = subprocess.run(
                    [sh_bin, str(ROOT / rel_script)],
                    env={"PATH": empty_bin},
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 3, msg=f"Expected exit 3 for {rel_script}: {res.stdout} {res.stderr}")

            # Mock docker returning unhealthy container -> exit 1; healthy -> exit 0
            docker_bin = Path(empty_bin) / "docker"
            docker_bin.write_text("#!/bin/sh\nprintf 'NAMES\\tIMAGE\\tSTATUS\\napp\\tnginx\\tUp 5m (unhealthy)\\n'\n", encoding="utf-8")
            docker_bin.chmod(0o755)
            res_unhealthy = subprocess.run(
                [sh_bin, str(ROOT / "scripts/dsm/containers/get_container_status.sh")],
                env={"PATH": empty_bin},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_unhealthy.returncode, 1)

            docker_bin.write_text("#!/bin/sh\nprintf 'NAMES\\tIMAGE\\tSTATUS\\napp\\tnginx\\tUp 5m (healthy)\\n'\n", encoding="utf-8")
            res_healthy = subprocess.run(
                [sh_bin, str(ROOT / "scripts/dsm/containers/get_container_status.sh")],
                env={"PATH": empty_bin},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_healthy.returncode, 0)

        # Verify partition filter pattern in get_storage_smart_summary.sh
        smart_src = (ROOT / "scripts/dsm/diagnostics/get_storage_smart_summary.sh").read_text(encoding="utf-8")
        self.assertIn("/dev/sata*p[0-9]*", smart_src)
        self.assertIn("/dev/sd[a-z][0-9]*", smart_src)
        self.assertIn("rc & 252", smart_src)

    def test_p1_10_empty_sid_fails_device_id_forwarded_and_persistent_mcp_session(self) -> None:
        # Empty sid must fail loudly
        cfg = SynologyConfig(url="https://127.0.0.1:5001", username="admin", password="pw", device_id="trusted-did-99")
        client = SynologyClient(cfg)
        captured_login: dict[str, object] = {}

        def _fake_empty_sid(cgi_path, params, **kwargs):
            captured_login.update(params)
            return {"success": True, "data": {"sid": ""}}

        with patch.object(client, "_raw_request", side_effect=_fake_empty_sid):
            with self.assertRaises(SynologyApiError):
                client.login()
        self.assertEqual(captured_login.get("device_id"), "trusted-did-99")

        # Persistent session reuse across multiple syno_execute calls in serve_stdio
        state = MockSynologyState(otp_required=True)
        with MockSynologyServer(state=state) as srv:
            mcp_cfg = SynologyConfig(
                url=srv.url,
                username=state.username,
                password=state.password,
                otp_code=state.valid_otp,
                ca_bundle=str(srv.cert_path),
            )
            reqs = "\n".join(
                [
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/call",
                            "params": {"name": "syno_execute", "arguments": {"api": "SYNO.API.Info", "method": "query"}},
                        }
                    ),
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "tools/call",
                            "params": {"name": "syno_execute", "arguments": {"api": "SYNO.DSM.Info", "method": "getinfo", "version": 2}},
                        }
                    ),
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {"name": "syno_execute", "arguments": {"api": "SYNO.Core.Share", "method": "list", "version": 1}},
                        }
                    ),
                ]
            ) + "\n"
            stdout = io.BytesIO()
            rc = serve_stdio(mcp_cfg, stdin=io.BytesIO(reqs.encode("utf-8")), stdout=stdout)
            self.assertEqual(rc, 0)
            out_lines = [json.loads(line) for line in stdout.getvalue().decode("ascii").splitlines()]
            self.assertEqual(len(out_lines), 3)
            self.assertTrue(all(not line["result"]["isError"] for line in out_lines))
            login_count = sum(1 for r in state.request_log if r["api"] == "SYNO.API.Auth" and r["method"] == "login")
            logout_count = sum(1 for r in state.request_log if r["api"] == "SYNO.API.Auth" and r["method"] == "logout")
            self.assertEqual(login_count, 1)
            self.assertEqual(logout_count, 1)
            self.assertEqual(len(state.sessions), 0)

    def test_wave4_synology_regressions(self) -> None:
        from syno.catalog import is_read_only_call

        # NEON-T5-08: TaskScheduler.get_output excluded from default read-only allowlist
        self.assertFalse(is_read_only_call("SYNO.Core.TaskScheduler", "get_output"))
        self.assertTrue(is_read_only_call("SYNO.Core.TaskScheduler", "list"))

        # CARB-T5-09: authenticated GET refused on both client and MCP
        cfg = SynologyConfig(url="https://127.0.0.1:5001", username="admin", password="pw")
        c = SynologyClient(cfg)
        c._sid = "active-sid"
        with self.assertRaises(ValueError):
            c.call("SYNO.DSM.Info", "getinfo", version=2, http_method="GET")
        mcp_get = handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {
                    "name": "syno_execute",
                    "arguments": {"api": "SYNO.DSM.Info", "method": "getinfo", "http_method": "GET"},
                },
            },
            cfg,
            client=c,
        )
        assert mcp_get is not None and mcp_get["result"]["isError"]
        self.assertIn("GET", mcp_get["result"]["content"][0]["text"])

        # HELI-T5-13 / NEON-T5-14: error codes 106/107/119 clear _sid/_syno_token and MCP retries read-only once
        for code in (106, 107, 119):
            c._sid = f"stale-{code}"
            c._syno_token = f"tok-{code}"
            with patch.object(c, "_raw_request", return_value={"success": False, "error": {"code": code}}):
                with self.assertRaises(SynologyApiError) as exc_ctx:
                    c.call("SYNO.DSM.Info", "getinfo", version=2)
            self.assertEqual(exc_ctx.exception.code, code)
            self.assertFalse(c.authenticated)
            self.assertEqual(c._syno_token, "")

        # MCP read-only auto-relogin once on 119
        c._sid = "expired-sid"
        calls_seen = {"login": 0, "info": 0}

        def _fake_login():
            calls_seen["login"] += 1
            c._sid = "fresh-sid"
            return {"authenticated": True}

        def _fake_raw(cgi_path, params, **kwargs):
            calls_seen["info"] += 1
            if params.get("_sid") == "expired-sid":
                return {"success": False, "error": {"code": 119}}
            return {"success": True, "data": {"model": "DS923+"}}

        with patch.object(c, "login", side_effect=_fake_login), patch.object(c, "_raw_request", side_effect=_fake_raw):
            reauth_resp = handle_jsonrpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 100,
                    "method": "tools/call",
                    "params": {"name": "syno_execute", "arguments": {"api": "SYNO.DSM.Info", "method": "getinfo", "version": 2}},
                },
                cfg,
                client=c,
            )
        assert reauth_resp is not None and not reauth_resp["result"]["isError"]
        self.assertEqual(calls_seen["login"], 1)
        self.assertEqual(calls_seen["info"], 2)

        # HELI-T5-12: backup-snapshots with mixed locked + unknown entry MUST report UNKNOWN
        stub = _StubAuditClient(
            {
                ("SYNO.DSM.Info", "getinfo"): {"version_string": "DSM 7.2", "temperature": 40},
                ("SYNO.Core.Security.AutoBlock", "get"): {"enable": True},
                ("SYNO.Core.Security.Firewall", "get"): {"enable": True},
                ("SYNO.Storage.CGI.Storage", "load_info"): {"storagePools": [{"id": "p1", "status": "normal"}]},
                ("SYNO.Storage.CGI.Smart", "get_health"): {"disks": [{"id": "d1", "status": "normal"}]},
                ("SYNO.Backup.Task", "list"): {"task_list": [{"name": "t1", "last_bkp_result": "done"}]},
                ("SYNO.DisasterRecovery.Snapshot", "list"): {"snapshots": [{"locked": True}, {"locked": "bad"}]},
            }
        )
        rep = run_audit(stub)  # type: ignore[arg-type]
        by_id = {chk["id"]: chk for chk in rep["checks"]}
        self.assertEqual(by_id["backup-snapshots"]["status"], "UNKNOWN")
        self.assertIn("1 immutable/locked", by_id["backup-snapshots"]["detail"])
        self.assertIn("1 missing valid lock status", by_id["backup-snapshots"]["detail"])
