"""Real-TLS loopback Mock Synology DSM 7.x simulator for hardware-free testing.

Simulates all 28 curated SYNO.* WebAPI namespaces in src/syno/catalog.py over real
HTTPS (ephemeral self-signed X.509 certificate for 127.0.0.1 generated via openssl).

Scenarios:
  - healthy         : All checks PASS (default)
  - degraded        : Degraded SHR pool, SMART warning disk, elevated temperature
  - backup-failed   : Failed Hyper Backup task & unlocked (non-immutable) snapshots
  - security-gaps   : Auto Block, Firewall, and DoS protection disabled
  - otp-required    : Enforces 2FA (error 403/404; valid OTP code is '123456')
  - least-privilege : Returns error 105 on Security/Storage/User/TaskScheduler APIs
  - rate-limited    : Returns transient HTTP 429 once per API call before succeeding
"""

from __future__ import annotations

from copy import deepcopy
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

from .catalog import list_apis

SCENARIOS: tuple[str, ...] = (
    "healthy",
    "degraded",
    "backup-failed",
    "security-gaps",
    "otp-required",
    "least-privilege",
    "rate-limited",
)

DEFAULT_MOCK_USER = "mock-admin"
DEFAULT_MOCK_PASS = "mock-pass-1234"
DEFAULT_MOCK_OTP = "123456"

_API_META: dict[str, dict[str, Any]] = {
    entry.api: {
        "path": entry.path,
        "minVersion": entry.min_version,
        "maxVersion": entry.max_version,
    }
    for entry in list_apis()
}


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


def _parse_json_param(raw: str | None, default: Any = None) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return raw


_MAX_CONTENT_LENGTH = 1024 * 1024
_MAX_REQUEST_LOG = 1000


class MockSynologyState:
    """In-memory stateful fake DSM 7.2 instance covering all 28 curated SYNO.* APIs."""

    def __init__(
        self,
        *,
        username: str = DEFAULT_MOCK_USER,
        password: str = DEFAULT_MOCK_PASS,
        otp_required: bool = False,
        scenario: str = "healthy",
    ) -> None:
        if scenario not in SCENARIOS:
            raise ValueError(f"Unknown scenario {scenario!r}. Choose one of: {', '.join(SCENARIOS)}")
        self.username = username
        self.password = password
        self.scenario = scenario
        self.otp_required = otp_required or (scenario == "otp-required")
        self.valid_otp = DEFAULT_MOCK_OTP
        self.omit_security_checks = scenario == "least-privilege"
        self.rate_limit_once = scenario == "rate-limited"
        self._rate_limited_keys: set[str] = set()

        self.sessions: dict[str, str] = {}  # sid -> synotoken
        self.write_events: list[dict[str, Any]] = []
        self.request_log: list[dict[str, str]] = []
        self._lock = threading.Lock()

        # Core system
        self.dsm_info: dict[str, Any] = {
            "model": "DS923+ (MOCK)",
            "version_string": "DSM 7.2.2-72806 Update 2",
            "ram": 8192,
            "temperature": 68 if scenario == "degraded" else 41,
            "temperature_warn": scenario == "degraded",
            "uptime": "14:22:08",
        }
        self.network: dict[str, Any] = {
            "server_name": "mock-nas-01",
            "dns_manual": True,
            "dns_primary": "1.1.1.1",
            "dns_secondary": "9.9.9.9",
            "gateway": "192.0.2.1",
        }
        self.certificates: list[dict[str, Any]] = [
            {"id": "default", "desc": "Synology default", "is_default": True, "valid_till": "2027-12-21T00:00:00Z"},
        ]

        # Security
        sec_enabled = scenario != "security-gaps"
        self.autoblock: dict[str, Any] = {"enable": sec_enabled, "attempts": 5, "within_minutes": 5, "block_list": []}
        self.firewall: dict[str, Any] = {"enable": sec_enabled, "profile": "LAN-Only" if sec_enabled else "Default"}
        self.dos: dict[str, Any] = {"enable": sec_enabled}

        # Users, shares, files
        self.users: list[dict[str, Any]] = [
            {"name": username, "description": "Mock automation account", "expired": "normal", "is_admin": True},
            {"name": "readonly-mon", "description": "Read-only monitor", "expired": "normal", "is_admin": False},
        ]
        self.shares: list[dict[str, Any]] = [
            {"name": "backups", "vol_path": "/volume1", "path": "/backups", "encryption": 0, "recyclebin": True},
            {"name": "docker", "vol_path": "/volume1", "path": "/docker", "encryption": 0, "recyclebin": False},
            {"name": "media", "vol_path": "/volume1", "path": "/media", "encryption": 0, "recyclebin": True},
        ]
        self.folders: dict[str, list[dict[str, Any]]] = {
            "/backups": [{"name": "daily", "path": "/backups/daily", "isdir": True}],
            "/docker": [{"name": "reverse-proxy", "path": "/docker/reverse-proxy", "isdir": True}],
            "/media": [{"name": "docs", "path": "/media/docs", "isdir": True}],
        }
        self.delete_tasks: dict[str, dict[str, Any]] = {}

        # Tasks
        self.tasks: list[dict[str, Any]] = [
            {"id": 1, "name": "Weekly DSM Health Report", "owner": "root", "enable": True, "last_exit_code": 0},
            {"id": 2, "name": "Monthly Btrfs Scrub Check", "owner": "root", "enable": True, "last_exit_code": 0},
        ]

        # Storage & SMART
        pool_status = "degraded" if scenario == "degraded" else "normal"
        disk2_status = "warning" if scenario == "degraded" else "normal"
        self.storage_pools: list[dict[str, Any]] = [
            {"id": "reuse_1", "status": pool_status, "raid_type": "shr_with_1_disk_protect", "size_total_gb": 16000},
        ]
        self.volumes: list[dict[str, Any]] = [
            {"id": "volume_1", "status": pool_status, "fs_type": "btrfs", "size_total_gb": 16000, "size_used_gb": 5400},
        ]
        self.disks: list[dict[str, Any]] = [
            {"id": "sata1", "model": "WD Red Plus (MOCK)", "status": "normal", "temp": 34, "reallocated_sectors": 0},
            {
                "id": "sata2",
                "model": "WD Red Plus (MOCK)",
                "status": disk2_status,
                "temp": 56 if scenario == "degraded" else 35,
                "reallocated_sectors": 14 if scenario == "degraded" else 0,
            },
        ]
        self.smart_tests: list[dict[str, Any]] = []

        # Backups & Snapshots
        bkp_result = "failed" if scenario == "backup-failed" else "done"
        self.backup_tasks: list[dict[str, Any]] = [
            {"task_id": 1, "name": "Offsite-B2", "type": "s3", "last_bkp_result": bkp_result, "last_bkp_time": "2026-12-21T01:00:00Z"},
        ]
        self.snapshots: list[dict[str, Any]] = [
            {
                "id": "snap-001",
                "share": "backups",
                "time": "2026-12-21T03:00:00Z",
                "locked": scenario != "backup-failed",
            },
        ]

        # Packages, containers, VMM, Surveillance, Download Station
        self.packages: list[dict[str, Any]] = [
            {"id": "ContainerManager", "name": "Container Manager", "version": "24.0.2-1535", "status": "running"},
            {"id": "HyperBackup", "name": "Hyper Backup", "version": "4.1.1-3958", "status": "running"},
            {"id": "SnapshotReplication", "name": "Snapshot Replication", "version": "7.4.4-1695", "status": "running"},
            {"id": "ActiveBackup", "name": "Active Backup for Business", "version": "2.7.0-3221", "status": "running"},
        ]
        self.containers: list[dict[str, Any]] = [
            {"name": "reverse-proxy", "image": "caddy:2", "status": "running"},
            {"name": "metrics", "image": "prom/prometheus:latest", "status": "running"},
        ]
        self.projects: list[dict[str, Any]] = [
            {"id": "proj-1", "name": "edge-proxy", "status": "RUNNING", "path": "/volume1/docker/reverse-proxy"},
        ]
        self.guests: list[dict[str, Any]] = [
            {"guest_id": "vm-001", "guest_name": "lab-linux", "status": "running", "vcpu_num": 2, "vram_size": 2048},
        ]
        self.cameras: list[dict[str, Any]] = [
            {"id": 1, "name": "Front-Door (MOCK)", "enabled": True, "status": "normal"},
            {"id": 2, "name": "Loading-Bay (MOCK)", "enabled": True, "status": "normal"},
        ]
        self.downloads: list[dict[str, Any]] = [
            {"id": "dbid_1", "title": "linux-iso.iso", "status": "downloading", "progress": 42},
        ]

    def _record_write(self, api: str, method: str, params: dict[str, str]) -> None:
        safe_params = {
            k: ("[REDACTED]" if k.lower() in ("passwd", "password", "otp_code", "_sid") else v)
            for k, v in params.items()
            if k not in ("api", "method", "version")
        }
        if len(self.write_events) >= _MAX_REQUEST_LOG:
            del self.write_events[0]
        self.write_events.append({"api": api, "method": method, "params": safe_params})

    def maybe_rate_limit(self, api: str, method: str) -> bool:
        if not self.rate_limit_once or api in ("SYNO.API.Info", "SYNO.API.Auth"):
            return False
        key = f"{api}.{method}"
        with self._lock:
            if key in self._rate_limited_keys:
                return False
            self._rate_limited_keys.add(key)
            return True

    def handle_api(self, api: str, method: str, params: dict[str, str], headers: dict[str, str]) -> dict[str, Any]:
        with self._lock:
            if len(self.request_log) >= _MAX_REQUEST_LOG:
                del self.request_log[0]
            self.request_log.append({"api": api, "method": method, "version": params.get("version", "")})
            return self._dispatch_locked(api, method, params, headers)

    def _dispatch_locked(self, api: str, method: str, params: dict[str, str], headers: dict[str, str]) -> dict[str, Any]:
        # 1. Unauthenticated discovery
        if api == "SYNO.API.Info":
            if method != "query":
                return {"success": False, "error": {"code": 103}}
            q = params.get("query", "all").strip()
            if q.lower() == "all":
                return {"success": True, "data": deepcopy(_API_META)}
            requested = [item.strip() for item in q.split(",") if item.strip()]
            return {"success": True, "data": {name: deepcopy(_API_META[name]) for name in requested if name in _API_META}}

        # 2. Authentication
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
                self.sessions.pop(params.get("_sid", ""), None)
                return {"success": True}
            return {"success": False, "error": {"code": 103}}

        # 3. Validate API exists & version range
        meta = _API_META.get(api)
        if meta is None:
            return {"success": False, "error": {"code": 102}}
        raw_ver = params.get("version")
        if raw_ver is not None:
            try:
                ver = int(raw_ver)
            except ValueError:
                return {"success": False, "error": {"code": 101}}
            if not (meta["minVersion"] <= ver <= meta["maxVersion"]):
                return {"success": False, "error": {"code": 104}}

        # 4. Require valid _sid and optional matching X-SYNO-TOKEN
        sid = params.get("_sid", "")
        expected_token = self.sessions.get(sid)
        if not expected_token:
            return {"success": False, "error": {"code": 119}}
        req_token = headers.get("x-syno-token", "")
        if req_token and req_token != expected_token:
            return {"success": False, "error": {"code": 105}}

        # 5. Least-privilege scenario blocks sensitive namespaces with 105
        if self.omit_security_checks and api in (
            "SYNO.Core.Security.AutoBlock",
            "SYNO.Core.Security.Firewall",
            "SYNO.Core.Security.DoS",
            "SYNO.Core.User",
            "SYNO.Core.TaskScheduler",
            "SYNO.Storage.CGI.Storage",
            "SYNO.Storage.CGI.Smart",
        ):
            return {"success": False, "error": {"code": 105}}

        # --- System ---
        if api == "SYNO.DSM.Info" and method == "getinfo":
            return {"success": True, "data": deepcopy(self.dsm_info)}

        if api == "SYNO.Core.System":
            if method in ("info", "get"):
                return {"success": True, "data": {**deepcopy(self.dsm_info), "serial": "MOCK0000000000"}}
            if method in ("reboot", "shutdown"):
                self._record_write(api, method, params)
                return {"success": True, "data": {"accepted": True, "action": method}}

        if api == "SYNO.Core.System.Utilization" and method == "get":
            return {
                "success": True,
                "data": {
                    "cpu": {"user_load": 7, "system_load": 3, "other_load": 1},
                    "memory": {"real_usage": 38, "total_real": 8192000},
                    "network": [{"device": "eth0", "rx": 12450, "tx": 8320}],
                },
            }

        # --- Packages ---
        if api == "SYNO.Core.Package":
            if method == "list":
                return {"success": True, "data": {"packages": deepcopy(self.packages), "total": len(self.packages)}}
            if method == "get":
                pkg_id = params.get("id", "")
                found = next((p for p in self.packages if p["id"] == pkg_id), None)
                return {"success": True, "data": deepcopy(found)} if found else {"success": False, "error": {"code": 102}}
            if method in ("start", "stop", "install", "uninstall"):
                self._record_write(api, method, params)
                pkg_id = params.get("id", "")
                if method == "install" and pkg_id and not any(p["id"] == pkg_id for p in self.packages):
                    self.packages.append({"id": pkg_id, "name": pkg_id, "version": "1.0.0", "status": "running"})
                elif method == "uninstall":
                    self.packages = [p for p in self.packages if p["id"] != pkg_id]
                else:
                    for p in self.packages:
                        if p["id"] == pkg_id:
                            p["status"] = "running" if method == "start" else "stopped"
                return {"success": True, "data": {"id": pkg_id, "method": method}}

        # --- Network & Certificates ---
        if api == "SYNO.Core.Network":
            if method in ("get", "list"):
                return {"success": True, "data": deepcopy(self.network)}
            if method == "set":
                self._record_write(api, method, params)
                for k in ("server_name", "dns_primary", "dns_secondary", "gateway"):
                    if k in params:
                        self.network[k] = params[k]
                return {"success": True, "data": deepcopy(self.network)}

        if api == "SYNO.Core.Certificate":
            if method in ("list", "get"):
                return {"success": True, "data": {"certificates": deepcopy(self.certificates)}}
            if method in ("import", "delete", "set"):
                self._record_write(api, method, params)
                return {"success": True, "data": {"action": method}}

        # --- Security ---
        if api == "SYNO.Core.Security.AutoBlock":
            if method in ("get", "list"):
                return {"success": True, "data": deepcopy(self.autoblock)}
            if method in ("set", "create", "delete"):
                self._record_write(api, method, params)
                if "enable" in params:
                    self.autoblock["enable"] = str(params["enable"]).lower() in ("1", "true", "yes")
                return {"success": True, "data": deepcopy(self.autoblock)}

        if api == "SYNO.Core.Security.Firewall":
            if method in ("get", "list"):
                return {"success": True, "data": deepcopy(self.firewall)}
            if method == "set":
                self._record_write(api, method, params)
                if "enable" in params:
                    self.firewall["enable"] = str(params["enable"]).lower() in ("1", "true", "yes")
                return {"success": True, "data": deepcopy(self.firewall)}

        if api == "SYNO.Core.Security.DoS":
            if method == "get":
                return {"success": True, "data": deepcopy(self.dos)}
            if method == "set":
                self._record_write(api, method, params)
                if "enable" in params:
                    self.dos["enable"] = str(params["enable"]).lower() in ("1", "true", "yes")
                return {"success": True, "data": deepcopy(self.dos)}

        # --- Task Scheduler ---
        if api == "SYNO.Core.TaskScheduler":
            if method == "list":
                return {"success": True, "data": {"tasks": deepcopy(self.tasks), "total": len(self.tasks)}}
            if method == "get":
                tid = int(params.get("id", "1") or "1")
                t = next((x for x in self.tasks if x["id"] == tid), None)
                return {"success": True, "data": deepcopy(t)} if t else {"success": False, "error": {"code": 102}}
            if method == "get_output":
                return {"success": True, "data": {"exit_code": 0, "stdout": "template: ok (mock)\n"}}
            if method in ("create", "set", "delete", "run", "enable", "disable"):
                self._record_write(api, method, params)
                return {"success": True, "data": {"action": method}}

        # --- Users & Shares ---
        if api == "SYNO.Core.User":
            if method == "list":
                return {"success": True, "data": {"users": deepcopy(self.users), "total": len(self.users)}}
            if method == "get":
                uname = params.get("name", "")
                u = next((x for x in self.users if x["name"] == uname), None)
                return {"success": True, "data": deepcopy(u)} if u else {"success": False, "error": {"code": 102}}
            if method in ("create", "set", "delete"):
                self._record_write(api, method, params)
                uname = params.get("name", "")
                if method == "create" and uname:
                    self.users.append({"name": uname, "description": "Mock created", "expired": "normal", "is_admin": False})
                elif method == "delete":
                    self.users = [x for x in self.users if x["name"] != uname]
                return {"success": True, "data": {"name": uname, "action": method}}

        if api == "SYNO.Core.Share":
            if method == "list":
                return {"success": True, "data": {"shares": deepcopy(self.shares), "total": len(self.shares)}}
            if method == "get":
                sname = params.get("name", "")
                s = next((x for x in self.shares if x["name"] == sname), None)
                return {"success": True, "data": deepcopy(s)} if s else {"success": False, "error": {"code": 102}}
            if method in ("create", "set", "delete"):
                self._record_write(api, method, params)
                sname = params.get("name", "")
                if method == "create" and sname:
                    self.shares.append({"name": sname, "vol_path": "/volume1", "path": f"/{sname}", "encryption": 0, "recyclebin": True})
                    self.folders[f"/{sname}"] = []
                elif method == "delete":
                    self.shares = [x for x in self.shares if x["name"] != sname]
                return {"success": True, "data": {"name": sname, "action": method}}

        # --- Storage & SMART ---
        if api == "SYNO.Storage.CGI.Storage":
            if method == "load_info":
                return {
                    "success": True,
                    "data": {
                        "storagePools": deepcopy(self.storage_pools),
                        "volumes": deepcopy(self.volumes),
                        "disks": deepcopy(self.disks),
                    },
                }
            if method == "get_disk_info":
                return {"success": True, "data": {"disks": deepcopy(self.disks)}}

        if api == "SYNO.Storage.CGI.Smart":
            if method in ("get_health", "get_info"):
                return {"success": True, "data": {"disks": deepcopy(self.disks)}}
            if method == "get_status":
                return {"success": True, "data": {"active_tests": deepcopy(self.smart_tests)}}
            if method in ("start_test", "abort_test"):
                self._record_write(api, method, params)
                return {"success": True, "data": {"action": method, "disk": params.get("disk", "sata1")}}

        # --- FileStation ---
        if api == "SYNO.FileStation.Info" and method == "get":
            return {"success": True, "data": {"hostname": self.network["server_name"], "is_manager": True, "support_file_request": True}}

        if api == "SYNO.FileStation.List":
            if method == "list_share":
                return {"success": True, "data": {"shares": deepcopy(self.shares), "total": len(self.shares)}}
            if method == "list":
                folder = params.get("folder_path", "/backups")
                items = self.folders.get(folder, [])
                return {"success": True, "data": {"files": deepcopy(items), "total": len(items), "offset": 0}}
            if method == "getinfo":
                return {"success": True, "data": {"files": [{"path": params.get("path", "/backups"), "isdir": True}]}}

        if api == "SYNO.FileStation.CreateFolder" and method == "create":
            self._record_write(api, method, params)
            parent = str(_parse_json_param(params.get("folder_path"), "/backups")).rstrip("/")
            name = str(_parse_json_param(params.get("name"), "new-folder")).strip("/")
            full_path = f"{parent}/{name}"
            self.folders.setdefault(parent, []).append({"name": name, "path": full_path, "isdir": True})
            self.folders.setdefault(full_path, [])
            return {"success": True, "data": {"folders": [{"name": name, "path": full_path, "isdir": True}]}}

        if api == "SYNO.FileStation.Delete":
            if method == "status":
                tid = params.get("taskid", "")
                return {"success": True, "data": self.delete_tasks.get(tid, {"finished": True})}
            if method in ("start", "stop", "delete"):
                self._record_write(api, method, params)
                tid = f"del-{secrets.token_hex(4)}"
                target = str(_parse_json_param(params.get("path"), ""))
                for parent, items in list(self.folders.items()):
                    self.folders[parent] = [it for it in items if it["path"] != target]
                self.delete_tasks[tid] = {"finished": True, "path": target}
                return {"success": True, "data": {"taskid": tid}}

        # --- Backups & Snapshots ---
        if api == "SYNO.Backup.Task":
            if method == "list":
                return {"success": True, "data": {"task_list": deepcopy(self.backup_tasks)}}
            if method in ("status", "get"):
                return {"success": True, "data": deepcopy(self.backup_tasks[0])}
            if method in ("backup", "cancel", "delete"):
                self._record_write(api, method, params)
                return {"success": True, "data": {"action": method, "task_id": params.get("task_id", 1)}}

        if api == "SYNO.ActiveBackup.Overview":
            if method == "get_device_overview":
                return {"success": True, "data": {"pc_count": 4, "server_count": 2, "vm_count": 3}}
            if method == "get_task_overview":
                return {"success": True, "data": {"success_count": 8, "warning_count": 1 if self.scenario == "backup-failed" else 0, "error_count": 0}}
            if method == "get_storage_overview":
                return {"success": True, "data": {"total_bytes": 16_000_000_000_000, "used_bytes": 2_400_000_000_000}}

        if api == "SYNO.DisasterRecovery.Snapshot":
            if method == "list":
                return {"success": True, "data": {"snapshots": deepcopy(self.snapshots)}}
            if method == "get":
                return {"success": True, "data": deepcopy(self.snapshots[0]) if self.snapshots else {}}
            if method in ("create", "delete", "lock"):
                self._record_write(api, method, params)
                if method == "create":
                    snap_id = f"snap-{len(self.snapshots) + 1:03d}"
                    self.snapshots.append({"id": snap_id, "share": params.get("share", "backups"), "time": "2026-12-21T12:00:00Z", "locked": False})
                    return {"success": True, "data": {"id": snap_id}}
                if method == "lock":
                    snap_id = params.get("id", "snap-001")
                    for s in self.snapshots:
                        if s["id"] == snap_id:
                            s["locked"] = True
                    return {"success": True, "data": {"id": snap_id, "locked": True}}
                if method == "delete":
                    snap_id = params.get("id", "")
                    self.snapshots = [s for s in self.snapshots if s["id"] != snap_id]
                    return {"success": True, "data": {"deleted": snap_id}}

        # --- Container Manager / Docker ---
        if api == "SYNO.Docker.Container":
            if method == "list":
                return {"success": True, "data": {"containers": deepcopy(self.containers), "total": len(self.containers)}}
            if method == "get":
                cname = params.get("name", "")
                c = next((x for x in self.containers if x["name"] == cname), None)
                return {"success": True, "data": deepcopy(c)} if c else {"success": False, "error": {"code": 102}}
            if method in ("start", "stop", "restart", "delete"):
                self._record_write(api, method, params)
                cname = params.get("name", "")
                if method == "delete":
                    self.containers = [x for x in self.containers if x["name"] != cname]
                else:
                    for c in self.containers:
                        if c["name"] == cname:
                            c["status"] = "running" if method in ("start", "restart") else "stopped"
                return {"success": True, "data": {"name": cname, "action": method}}

        if api == "SYNO.Docker.Project":
            if method == "list":
                return {"success": True, "data": {"projects": deepcopy(self.projects), "total": len(self.projects)}}
            if method == "get":
                pname = params.get("name", "")
                p = next((x for x in self.projects if x["name"] == pname), None)
                return {"success": True, "data": deepcopy(p)} if p else {"success": False, "error": {"code": 102}}
            if method in ("start", "stop", "build", "delete"):
                self._record_write(api, method, params)
                return {"success": True, "data": {"action": method, "name": params.get("name", "")}}

        # --- VMM, Surveillance, Download Station ---
        if api == "SYNO.Virtualization.API.Guest":
            if method == "list":
                return {"success": True, "data": {"guests": deepcopy(self.guests)}}
            if method == "get":
                gid = params.get("guest_id", "vm-001")
                g = next((x for x in self.guests if x["guest_id"] == gid), None)
                return {"success": True, "data": deepcopy(g)} if g else {"success": False, "error": {"code": 102}}
            if method in ("poweron", "poweroff", "shutdown", "create", "delete"):
                self._record_write(api, method, params)
                return {"success": True, "data": {"action": method, "guest_id": params.get("guest_id", "vm-001")}}

        if api == "SYNO.SurveillanceStation.Camera":
            if method in ("list", "getinfo"):
                return {"success": True, "data": {"cameras": deepcopy(self.cameras), "total": len(self.cameras)}}
            if method in ("enable", "disable", "delete"):
                self._record_write(api, method, params)
                return {"success": True, "data": {"action": method}}

        if api == "SYNO.DownloadStation.Task":
            if method in ("list", "getinfo"):
                return {"success": True, "data": {"tasks": deepcopy(self.downloads), "total": len(self.downloads)}}
            if method in ("create", "pause", "resume", "delete"):
                self._record_write(api, method, params)
                return {"success": True, "data": {"action": method}}

        return {"success": False, "error": {"code": 103}}


class _QuietTLSServer(ThreadingHTTPServer):
    """ThreadingHTTPServer that wraps accepted sockets per thread and suppresses TLS EOF noise."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], handler_cls: type[BaseHTTPRequestHandler], ssl_context: ssl.SSLContext) -> None:
        self.ssl_context = ssl_context
        super().__init__(server_address, handler_cls)

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        tls_conn: ssl.SSLSocket | None = None
        try:
            request.settimeout(5.0)
            tls_conn = self.ssl_context.wrap_socket(request, server_side=True)
            self.finish_request(tls_conn, client_address)
        except Exception:
            self.handle_error(tls_conn or request, client_address)
        finally:
            if tls_conn is not None:
                self.shutdown_request(tls_conn)
            else:
                self.shutdown_request(request)

    def handle_error(self, request: Any, client_address: Any) -> None:
        return


class MockSynologyServer:
    """Context-managed real-TLS loopback DSM 7.x simulator."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        state: MockSynologyState | None = None,
        scenario: str = "healthy",
        cert_out: Path | str | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.state = state or MockSynologyState(scenario=scenario)
        self._cert_out = Path(cert_out) if cert_out else None
        self._tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self.cert_path: Path | None = None
        self._server: _QuietTLSServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        if not self._server:
            raise RuntimeError("MockSynologyServer is not started")
        bound_port = self._server.server_address[1]
        display_host = f"[{self.host}]" if ":" in self.host and not self.host.startswith("[") else self.host
        return f"https://{display_host}:{bound_port}"

    def start(self) -> "MockSynologyServer":
        self._tmpdir = tempfile.TemporaryDirectory(prefix="syno-mock-")
        cert_path, key_path = generate_self_signed_cert(Path(self._tmpdir.name))
        if self._cert_out is not None:
            self._cert_out.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(cert_path, self._cert_out)
            self.cert_path = self._cert_out
        else:
            self.cert_path = cert_path

        state = self.state

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_json(self, code: int, payload: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                if extra_headers:
                    for hk, hv in extra_headers.items():
                        self.send_header(hk, hv)
                self.end_headers()
                self.wfile.write(raw)

            def _dispatch(self, params: dict[str, str]) -> None:
                parsed = urlparse(self.path)
                if parsed.path not in ("/webapi/query.cgi", "/webapi/entry.cgi"):
                    self._send_json(404, {"success": False, "error": {"code": 102}})
                    return
                api = params.get("api", "")
                method = params.get("method", "")
                if state.maybe_rate_limit(api, method):
                    self._send_json(429, {"success": False, "error": {"code": 100}}, {"Retry-After": "0"})
                    return
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                result = state.handle_api(api, method, params, hdrs)
                self._send_json(200, result)

            def do_GET(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                qs = {k: v[0] for k, v in parse_qs(parsed.query).items()}
                self._dispatch(qs)

            def do_POST(self) -> None:  # noqa: N802
                raw_len = self.headers.get("Content-Length", "0") or "0"
                try:
                    length = int(raw_len)
                except ValueError:
                    self._send_json(400, {"success": False, "error": {"code": 101}})
                    return
                if length < 0 or length > _MAX_CONTENT_LENGTH:
                    self._send_json(413, {"success": False, "error": {"code": 101}})
                    return
                raw = self.rfile.read(length).decode("utf-8", errors="replace")
                form = {k: v[0] for k, v in parse_qs(raw).items()}
                parsed = urlparse(self.path)
                qs = {k: v[0] for k, v in parse_qs(parsed.query).items()}
                merged = {**qs, **form}
                self._dispatch(merged)

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        server = _QuietTLSServer((self.host, self.port), _Handler, ctx)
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
            if self._cert_out is None:
                self.cert_path = None

    def __enter__(self) -> "MockSynologyServer":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


def run_self_test() -> dict[str, Any]:
    """Run an offline loopback self-test verifying all 28 curated APIs & core scenarios."""
    from .audit import run_audit
    from .client import SynologyApiError, SynologyClient
    from .config import SynologyConfig

    checked_apis = 0
    scenario_summaries: dict[str, dict[str, int]] = {}

    for scenario in SCENARIOS:
        state = MockSynologyState(scenario=scenario)
        with MockSynologyServer(state=state) as srv:
            otp = state.valid_otp if state.otp_required else ""
            cfg = SynologyConfig(
                url=srv.url,
                username=state.username,
                password=state.password,
                otp_code=otp,
                ca_bundle=str(srv.cert_path),
            )
            with SynologyClient(cfg) as client:
                if scenario == "healthy":
                    info = client.call("SYNO.API.Info", "query", params={"query": "all"})
                    for entry in list_apis():
                        if entry.api not in info:
                            raise AssertionError(f"Missing API from mock SYNO.API.Info: {entry.api}")
                        if entry.api != "SYNO.API.Auth" and entry.read_methods:
                            client.call(entry.api, entry.read_methods[0], version=entry.max_version)
                            checked_apis += 1
                    # Verify strict TLS rejects unpinned cert
                    rejected = False
                    try:
                        with SynologyClient(SynologyConfig(url=srv.url)) as unpinned:
                            unpinned.call("SYNO.API.Info", "query", params={"query": "all"})
                    except SynologyApiError:
                        rejected = True
                    if not rejected:
                        raise AssertionError("Expected default strict TLS to reject self-signed mock cert")

                report = run_audit(client)
                scenario_summaries[scenario] = report["summary"]

    return {"status": "ok", "checked_read_apis": checked_apis, "scenarios": scenario_summaries}
