"""Curated Synology DSM 7.x SYNO.* API registry and (api, method) read-only allowlist.

NOTE: Synology routes both reads and writes through /webapi/entry.cgi and frequently
accepts POST for read-only operations. HTTP verb checks alone are NOT safe; read-only
enforcement MUST check exact (api, method) pairs against this registry.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class SynoApiEntry:
    """Metadata describing a curated DSM WebAPI interface."""

    api: str
    path: str
    min_version: int
    max_version: int
    category: str
    official: bool
    read_methods: tuple[str, ...]
    write_methods: tuple[str, ...]
    summary: str
    dsm_notes: str = ""
    key_params: tuple[str, ...] = ()

    def to_card(self, *, detail: bool = False) -> dict[str, Any]:
        card: dict[str, Any] = {
            "api": self.api,
            "path": self.path,
            "versions": f"{self.min_version}-{self.max_version}",
            "category": self.category,
            "official": self.official,
            "read_methods": list(self.read_methods),
            "write_methods": list(self.write_methods),
            "summary": self.summary,
        }
        if detail:
            card["dsm_notes"] = self.dsm_notes
            card["key_params"] = list(self.key_params)
        return card


API_REGISTRY: tuple[SynoApiEntry, ...] = (
    # --- Core Discovery & Auth (Official) ---
    SynoApiEntry(
        api="SYNO.API.Info",
        path="query.cgi",
        min_version=1,
        max_version=1,
        category="core",
        official=True,
        read_methods=("query",),
        write_methods=(),
        summary="Discover installed SYNO.* APIs, CGI paths, and supported version ranges.",
        dsm_notes="Always call query with query=all or a comma-separated API list before assuming undocumented versions.",
        key_params=("query",),
    ),
    SynoApiEntry(
        api="SYNO.API.Auth",
        path="entry.cgi",
        min_version=3,
        max_version=7,
        category="core",
        official=True,
        read_methods=("login", "logout"),
        write_methods=(),
        summary="Authenticate to DSM WebAPI and obtain _sid (and optional SynoToken for CSRF).",
        dsm_notes="Prefer version 6 or 7 with enable_syno_token=yes on DSM 7.x. Pass otp_code when 2FA is enabled.",
        key_params=("account", "passwd", "session", "format", "otp_code", "enable_syno_token"),
    ),
    # --- Core System & Security (Community-observed / internal) ---
    SynoApiEntry(
        api="SYNO.DSM.Info",
        path="entry.cgi",
        min_version=1,
        max_version=2,
        category="system",
        official=False,
        read_methods=("getinfo",),
        write_methods=(),
        summary="Read NAS model, DSM version string, RAM, temperature, and uptime.",
        dsm_notes="Verify version via SYNO.API.Info; commonly used for health probes and inventory.",
    ),
    SynoApiEntry(
        api="SYNO.Core.System",
        path="entry.cgi",
        min_version=1,
        max_version=3,
        category="system",
        official=False,
        read_methods=("info", "get"),
        write_methods=("reboot", "shutdown"),
        summary="Query hardware/system info or trigger reboot/shutdown (write-gated).",
        dsm_notes="Undocumented internal API; reboot/shutdown require explicit write opt-in and maintenance window.",
    ),
    SynoApiEntry(
        api="SYNO.Core.System.Utilization",
        path="entry.cgi",
        min_version=1,
        max_version=1,
        category="system",
        official=False,
        read_methods=("get",),
        write_methods=(),
        summary="Read CPU, memory, disk I/O, volume, and network utilization metrics.",
    ),
    SynoApiEntry(
        api="SYNO.Core.Package",
        path="entry.cgi",
        min_version=1,
        max_version=2,
        category="system",
        official=False,
        read_methods=("list", "get"),
        write_methods=("start", "stop", "install", "uninstall"),
        summary="List installed Package Center packages or control package state.",
        dsm_notes="Use additional=[\"status\",\"description\"] for richer inventory.",
        key_params=("additional", "id"),
    ),
    SynoApiEntry(
        api="SYNO.Core.Network",
        path="entry.cgi",
        min_version=1,
        max_version=2,
        category="network",
        official=False,
        read_methods=("get", "list"),
        write_methods=("set",),
        summary="Read or update DSM hostname, DNS, default gateway, and general network settings.",
    ),
    SynoApiEntry(
        api="SYNO.Core.Certificate",
        path="entry.cgi",
        min_version=1,
        max_version=1,
        category="security",
        official=False,
        read_methods=("list", "get"),
        write_methods=("import", "delete", "set"),
        summary="Inspect TLS certificates, expiration dates, and service bindings.",
    ),
    SynoApiEntry(
        api="SYNO.Core.Security.AutoBlock",
        path="entry.cgi",
        min_version=1,
        max_version=1,
        category="security",
        official=False,
        read_methods=("get", "list"),
        write_methods=("set", "create", "delete"),
        summary="Read or manage DSM Auto Block brute-force protection policy and blocklist.",
    ),
    SynoApiEntry(
        api="SYNO.Core.Security.Firewall",
        path="entry.cgi",
        min_version=1,
        max_version=1,
        category="security",
        official=False,
        read_methods=("get", "list"),
        write_methods=("set",),
        summary="Read DSM firewall enablement status and active profile summary.",
    ),
    SynoApiEntry(
        api="SYNO.Core.Security.DoS",
        path="entry.cgi",
        min_version=1,
        max_version=1,
        category="security",
        official=False,
        read_methods=("get",),
        write_methods=("set",),
        summary="Read or toggle DSM DoS protection settings.",
    ),
    SynoApiEntry(
        api="SYNO.Core.TaskScheduler",
        path="entry.cgi",
        min_version=1,
        max_version=4,
        category="tasks",
        official=False,
        read_methods=("list", "get"),
        write_methods=("create", "set", "delete", "run", "enable", "disable"),
        summary="Inspect DSM Task Scheduler jobs and outputs, or run/manage tasks.",
        dsm_notes=(
            "SECURITY NOTE: get_output returns task script stdout/stderr and may expose secrets, "
            "tokens, or sensitive paths into logs or LLM context. It is intentionally excluded from "
            "the default read-only allowlist and requires explicit write-unlock opt-in."
        ),
    ),
    SynoApiEntry(
        api="SYNO.Core.User",
        path="entry.cgi",
        min_version=1,
        max_version=1,
        category="security",
        official=False,
        read_methods=("list", "get"),
        write_methods=("create", "set", "delete"),
        summary="List DSM local users and inspect account state (expired, admin status).",
    ),
    SynoApiEntry(
        api="SYNO.Core.Share",
        path="entry.cgi",
        min_version=1,
        max_version=1,
        category="storage",
        official=False,
        read_methods=("list", "get"),
        write_methods=("create", "set", "delete"),
        summary="List shared folders, quotas, encryption state, and recycle bin settings.",
        key_params=("additional", "name", "offset", "limit"),
    ),
    # --- Storage & SMART (Community-observed) ---
    SynoApiEntry(
        api="SYNO.Storage.CGI.Storage",
        path="entry.cgi",
        min_version=1,
        max_version=1,
        category="storage",
        official=False,
        read_methods=("load_info", "get_disk_info"),
        write_methods=(),
        summary="Read storage pools, RAID status, volumes, free space, and physical disks.",
        dsm_notes="DSM 7.2+ endpoint; verify availability with SYNO.API.Info.",
    ),
    SynoApiEntry(
        api="SYNO.Storage.CGI.Smart",
        path="entry.cgi",
        min_version=1,
        max_version=1,
        category="storage",
        official=False,
        read_methods=("get_health", "get_info", "get_status"),
        write_methods=("start_test", "abort_test"),
        summary="Query SMART health summary/attributes or start/abort drive SMART tests.",
    ),
    # --- FileStation (Official) ---
    SynoApiEntry(
        api="SYNO.FileStation.Info",
        path="entry.cgi",
        min_version=1,
        max_version=2,
        category="apps",
        official=True,
        read_methods=("get",),
        write_methods=(),
        summary="Get FileStation version, hostname, and manager privilege metadata.",
    ),
    SynoApiEntry(
        api="SYNO.FileStation.List",
        path="entry.cgi",
        min_version=1,
        max_version=2,
        category="apps",
        official=True,
        read_methods=("list_share", "list", "getinfo"),
        write_methods=(),
        summary="List shared folders, directory contents, and file/folder metadata.",
        key_params=("folder_path", "offset", "limit", "additional"),
    ),
    SynoApiEntry(
        api="SYNO.FileStation.CreateFolder",
        path="entry.cgi",
        min_version=1,
        max_version=2,
        category="apps",
        official=True,
        read_methods=(),
        write_methods=("create",),
        summary="Create folders inside a shared folder (write-gated).",
        key_params=("folder_path", "name", "force_parent"),
    ),
    SynoApiEntry(
        api="SYNO.FileStation.Delete",
        path="entry.cgi",
        min_version=1,
        max_version=2,
        category="apps",
        official=True,
        read_methods=("status",),
        write_methods=("start", "stop", "delete"),
        summary="Delete files/folders or poll deletion task status (writes gated).",
        key_params=("path", "taskid"),
    ),
    # --- Backup & Snapshots (Community-observed) ---
    SynoApiEntry(
        api="SYNO.Backup.Task",
        path="entry.cgi",
        min_version=1,
        max_version=1,
        category="backup",
        official=False,
        read_methods=("list", "status", "get"),
        write_methods=("backup", "cancel", "delete"),
        summary="List Hyper Backup tasks and inspect last backup status/result.",
    ),
    SynoApiEntry(
        api="SYNO.ActiveBackup.Overview",
        path="entry.cgi",
        min_version=1,
        max_version=1,
        category="backup",
        official=False,
        read_methods=("get_device_overview", "get_task_overview", "get_storage_overview"),
        write_methods=(),
        summary="Read Active Backup for Business device, task, and storage overview.",
    ),
    SynoApiEntry(
        api="SYNO.DisasterRecovery.Snapshot",
        path="entry.cgi",
        min_version=1,
        max_version=1,
        category="backup",
        official=False,
        read_methods=("list", "get"),
        write_methods=("create", "delete", "lock"),
        summary="Inspect Btrfs snapshots and immutability/lock status.",
        dsm_notes="Verify version/method names on DSM 7.2+ via SYNO.API.Info.",
    ),
    # --- Containers / Apps (Mixed) ---
    SynoApiEntry(
        api="SYNO.Docker.Container",
        path="entry.cgi",
        min_version=1,
        max_version=1,
        category="containers",
        official=False,
        read_methods=("list", "get"),
        write_methods=("start", "stop", "restart", "delete"),
        summary="List Container Manager (Docker) containers or manage container lifecycle.",
    ),
    SynoApiEntry(
        api="SYNO.Docker.Project",
        path="entry.cgi",
        min_version=1,
        max_version=1,
        category="containers",
        official=False,
        read_methods=("list", "get"),
        write_methods=("start", "stop", "build", "delete"),
        summary="List Container Manager Compose projects or control project lifecycle.",
    ),
    SynoApiEntry(
        api="SYNO.Virtualization.API.Guest",
        path="entry.cgi",
        min_version=1,
        max_version=1,
        category="apps",
        official=True,
        read_methods=("list", "get"),
        write_methods=("poweron", "poweroff", "shutdown", "create", "delete"),
        summary="Query or control Virtual Machine Manager (VMM) guests.",
    ),
    SynoApiEntry(
        api="SYNO.SurveillanceStation.Camera",
        path="entry.cgi",
        min_version=1,
        max_version=9,
        category="apps",
        official=True,
        read_methods=("list", "getinfo"),
        write_methods=("enable", "disable", "delete"),
        summary="List Surveillance Station cameras and connection status.",
    ),
    SynoApiEntry(
        api="SYNO.DownloadStation.Task",
        path="entry.cgi",
        min_version=1,
        max_version=3,
        category="apps",
        official=True,
        read_methods=("list", "getinfo"),
        write_methods=("create", "pause", "resume", "delete"),
        summary="List or manage Download Station tasks.",
    ),
)

_API_INDEX: dict[str, SynoApiEntry] = {entry.api: entry for entry in API_REGISTRY}

# Explicit lowercase (api, method) allowlist for read-only operations.
# Auth login/logout are intentionally handled by client.login()/logout(), NOT arbitrary execute.
_READ_ONLY_ALLOWLIST: frozenset[tuple[str, str]] = frozenset(
    (entry.api.lower(), method.lower())
    for entry in API_REGISTRY
    for method in entry.read_methods
    if entry.api != "SYNO.API.Auth"
)


def list_apis() -> tuple[SynoApiEntry, ...]:
    """Return all curated SYNO.* registry entries."""
    return API_REGISTRY


def get_api_entry(api: str) -> SynoApiEntry | None:
    """Look up a single SYNO.* registry entry (case-insensitive)."""
    target = api.strip().lower()
    for entry in API_REGISTRY:
        if entry.api.lower() == target:
            return entry
    return None


def is_read_only_call(api: str, method: str) -> bool:
    """Return True ONLY if (api, method) is explicitly allowlisted as read-only."""
    return (api.strip().lower(), method.strip().lower()) in _READ_ONLY_ALLOWLIST


def search_apis(
    query: str = "",
    *,
    category: str | None = None,
    official_only: bool = False,
    limit: int = 15,
    detail: bool = False,
) -> list[dict[str, Any]]:
    """Search the offline SYNO.* API registry using simple multi-term substring scoring."""
    tokens = [t.lower() for t in query.split() if t.strip()]
    cat_filter = category.strip().lower() if category else None
    capped_limit = max(1, min(int(limit), 50))

    scored: list[tuple[int, SynoApiEntry]] = []
    for entry in API_REGISTRY:
        if cat_filter and entry.category.lower() != cat_filter:
            continue
        if official_only and not entry.official:
            continue
        haystack = " ".join(
            [
                entry.api,
                entry.category,
                entry.summary,
                entry.dsm_notes,
                " ".join(entry.read_methods),
                " ".join(entry.write_methods),
                " ".join(entry.key_params),
            ]
        ).lower()
        if not tokens:
            scored.append((1, entry))
            continue
        score = 0
        matched_all = True
        for tok in tokens:
            if tok in entry.api.lower():
                score += 4
            elif tok in entry.category.lower():
                score += 3
            elif tok in haystack:
                score += 1
            else:
                matched_all = False
                break
        if matched_all:
            scored.append((score, entry))

    scored.sort(key=lambda pair: (-pair[0], pair[1].api))
    return [entry.to_card(detail=detail) for _, entry in scored[:capped_limit]]
