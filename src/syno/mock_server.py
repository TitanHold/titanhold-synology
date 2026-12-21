"""Real-TLS loopback Mock Synology DSM 7.x server for hardware-free testing.

Generates an ephemeral self-signed X.509 certificate for 127.0.0.1 via openssl
so strict TLS pinning (--ca-bundle) and default TLS rejection can both be verified.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import shutil
import ssl
import subprocess
import tempfile
import threading
from typing import Any
from urllib.parse import parse_qs, urlparse


def generate_self_signed_cert(directory: Path) -> tuple[Path, Path]:
    """Generate an ephemeral self-signed cert/key for 127.0.0.1 using openssl."""
    if shutil.which("openssl") is None:
        raise RuntimeError("openssl is required to generate ephemeral TLS certificates for MockSynologyServer")
    cert_path = directory / "mock-dsm.pem"
    key_path = directory / "mock-dsm.key"
    cmd = [
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-keyout",
        str(key_path),
        "-out",
        str(cert_path),
        "-days",
        "1",
        "-nodes",
        "-subj",
        "/CN=127.0.0.1",
        "-addext",
        "subjectAltName=IP:127.0.0.1,DNS:localhost",
    ]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return cert_path, key_path


class MockSynologyState:
    """In-memory fake DSM state for offline unit/E2E testing."""

    def __init__(self, *, username: str = "admin", password: str = "mock-pass-1234", otp_required: bool = False) -> None:
        self.username = username
        self.password = password
        self.otp_required = otp_required
        self.valid_otp = "123456"
        self.sessions: dict[str, str] = {}  # sid -> synotoken
        self.write_events: list[dict[str, Any]] = []
        self.omit_security_checks: bool = False
        self.packages: list[dict[str, Any]] = [
            {"id": "ContainerManager", "name": "Container Manager", "version": "24.0.2-1535", "status": "running"},
            {"id": "HyperBackup", "name": "Hyper Backup", "version": "4.1.1-3958", "status": "running"},
            {"id": "SnapshotReplication", "name": "Snapshot Replication", "version": "7.4.4-1695", "status": "running"},
        ]
        self.containers: list[dict[str, Any]] = [
            {"name": "reverse-proxy", "image": "caddy:2", "status": "running"},
            {"name": "metrics", "image": "prom/prometheus:latest", "status": "running"},
        ]

    def handle_api(self, api: str, method: str, params: dict[str, str], headers: dict[str, str]) -> dict[str, Any]:
        if api == "SYNO.API.Info" and method == "query":
            return {
                "success": True,
                "data": {
                    "SYNO.API.Auth": {"path": "entry.cgi", "minVersion": 3, "maxVersion": 7},
                    "SYNO.DSM.Info": {"path": "entry.cgi", "minVersion": 1, "maxVersion": 2},
                    "SYNO.Storage.CGI.Storage": {"path": "entry.cgi", "minVersion": 1, "maxVersion": 1},
                    "SYNO.Storage.CGI.Smart": {"path": "entry.cgi", "minVersion": 1, "maxVersion": 1},
                    "SYNO.Core.Package": {"path": "entry.cgi", "minVersion": 1, "maxVersion": 2},
                    "SYNO.Core.Security.AutoBlock": {"path": "entry.cgi", "minVersion": 1, "maxVersion": 1},
                    "SYNO.Core.Security.Firewall": {"path": "entry.cgi", "minVersion": 1, "maxVersion": 1},
                    "SYNO.Backup.Task": {"path": "entry.cgi", "minVersion": 1, "maxVersion": 1},
                    "SYNO.DisasterRecovery.Snapshot": {"path": "entry.cgi", "minVersion": 1, "maxVersion": 1},
                    "SYNO.Docker.Container": {"path": "entry.cgi", "minVersion": 1, "maxVersion": 1},
                },
            }

        if api == "SYNO.API.Auth":
            if method == "login":
                if params.get("account") != self.username or params.get("passwd") != self.password:
                    return {"success": False, "error": {"code": 400}}
                if self.otp_required:
                    otp = params.get("otp_code", "")
                    if not otp:
                        return {"success": False, "error": {"code": 403}}
                    if otp != self.valid_otp:
                        return {"success": False, "error": {"code": 404}}
                sid = secrets.token_hex(16)
                token = secrets.token_hex(12)
                self.sessions[sid] = token
                return {"success": True, "data": {"sid": sid, "synotoken": token}}
            if method == "logout":
                sid = params.get("_sid", "")
                self.sessions.pop(sid, None)
                return {"success": True}
            return {"success": False, "error": {"code": 103}}

        # Require valid session + matching SynoToken for non-Info/Auth calls
        sid = params.get("_sid", "")
        expected_token = self.sessions.get(sid)
        if not expected_token:
            return {"success": False, "error": {"code": 119}}
        req_token = headers.get("x-syno-token", "")
        if req_token and req_token != expected_token:
            return {"success": False, "error": {"code": 105}}

        if api == "SYNO.DSM.Info" and method == "getinfo":
            return {
                "success": True,
                "data": {
                    "model": "DS923+ (MOCK)",
                    "version_string": "DSM 7.2.2-72806 Update 2",
                    "ram": 8192,
                    "temperature": 41,
                    "temperature_warn": False,
                    "uptime": "12:34:56",
                },
            }

        if api == "SYNO.Core.Security.AutoBlock" and method == "get":
            if self.omit_security_checks:
                return {"success": False, "error": {"code": 105}}
            return {"success": True, "data": {"enable": True, "attempts": 5, "within_minutes": 5}}

        if api == "SYNO.Core.Security.Firewall" and method == "get":
            if self.omit_security_checks:
                return {"success": False, "error": {"code": 105}}
            return {"success": True, "data": {"enable": True, "profile": "LAN-Only"}}

        if api == "SYNO.Storage.CGI.Storage" and method == "load_info":
            return {
                "success": True,
                "data": {
                    "storagePools": [{"id": "reuse_1", "status": "normal", "raid_type": "shr_with_1_disk_protect"}],
                    "volumes": [{"id": "volume_1", "status": "normal", "size_total_gb": 16000, "size_used_gb": 5400}],
                },
            }

        if api == "SYNO.Storage.CGI.Smart" and method == "get_health":
            return {
                "success": True,
                "data": {
                    "disks": [
                        {"id": "sata1", "status": "normal", "temp": 34},
                        {"id": "sata2", "status": "normal", "temp": 35},
                    ]
                },
            }

        if api == "SYNO.Core.Package" and method == "list":
            return {"success": True, "data": {"packages": self.packages, "total": len(self.packages)}}

        if api == "SYNO.Core.Package" and method in ("start", "stop"):
            pkg_id = params.get("id", "")
            self.write_events.append({"api": api, "method": method, "id": pkg_id})
            for p in self.packages:
                if p["id"] == pkg_id:
                    p["status"] = "running" if method == "start" else "stopped"
            return {"success": True, "data": {"id": pkg_id, "method": method}}

        if api == "SYNO.Core.Share" and method == "list":
            return {
                "success": True,
                "data": {"shares": [{"name": "backups", "vol_path": "/volume1"}, {"name": "docker", "vol_path": "/volume1"}]},
            }

        if api == "SYNO.Backup.Task" and method == "list":
            return {
                "success": True,
                "data": {"task_list": [{"task_id": 1, "name": "Offsite-B2", "last_bkp_result": "done"}]},
            }

        if api == "SYNO.DisasterRecovery.Snapshot" and method == "list":
            return {
                "success": True,
                "data": {"snapshots": [{"share": "backups", "time": "2026-12-21T03:00:00Z", "locked": True}]},
            }

        if api == "SYNO.Docker.Container" and method == "list":
            return {"success": True, "data": {"containers": self.containers, "total": len(self.containers)}}

        return {"success": False, "error": {"code": 102}}


class MockSynologyServer:
    """Context-managed real-TLS loopback DSM WebAPI mock server."""

    def __init__(self, *, host: str = "127.0.0.1", port: int = 0, state: MockSynologyState | None = None) -> None:
        self.host = host
        self.port = port
        self.state = state or MockSynologyState()
        self._tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self.cert_path: Path | None = None
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        if not self._server:
            raise RuntimeError("MockSynologyServer is not started")
        bound_port = self._server.server_address[1]
        return f"https://{self.host}:{bound_port}"

    def start(self) -> "MockSynologyServer":
        self._tmpdir = tempfile.TemporaryDirectory(prefix="syno-mock-")
        cert_path, key_path = generate_self_signed_cert(Path(self._tmpdir.name))
        self.cert_path = cert_path

        state = self.state

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_json(self, code: int, payload: dict[str, Any]) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _dispatch(self, params: dict[str, str]) -> None:
                parsed = urlparse(self.path)
                if parsed.path not in ("/webapi/query.cgi", "/webapi/entry.cgi"):
                    self._send_json(404, {"success": False, "error": {"code": 102}})
                    return
                api = params.get("api", "")
                method = params.get("method", "")
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                result = state.handle_api(api, method, params, hdrs)
                self._send_json(200, result)

            def do_GET(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                qs = {k: v[0] for k, v in parse_qs(parsed.query).items()}
                self._dispatch(qs)

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(min(length, 1024 * 1024)).decode("utf-8", errors="replace")
                form = {k: v[0] for k, v in parse_qs(raw).items()}
                parsed = urlparse(self.path)
                qs = {k: v[0] for k, v in parse_qs(parsed.query).items()}
                merged = {**qs, **form}
                self._dispatch(merged)

        server = ThreadingHTTPServer((self.host, self.port), _Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        self._server = server
        self._thread = threading.Thread(target=server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread:
            self._thread.join(timeout=2.0)
            self._thread = None
        if self._tmpdir:
            self._tmpdir.cleanup()
            self._tmpdir = None
            self.cert_path = None

    def __enter__(self) -> "MockSynologyServer":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()
