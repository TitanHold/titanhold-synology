"""Read-only Synology DSM posture audit (table, JSON, and HTML output).

Invariant: Missing, unreachable, or permission-denied telemetry MUST be recorded as
UNKNOWN — never coerced to PASS / HEALTHY.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import html
from typing import Any

from .client import SynologyClient, SynologyError


@dataclass(frozen=True)
class AuditCheck:
    id: str
    category: str
    title: str
    status: str  # PASS | WARN | FAIL | UNKNOWN
    detail: str
    remediation: str = ""


def _status_from_bool(val: Any, *, true_status: str = "PASS", false_status: str = "WARN", true_msg: str, false_msg: str) -> tuple[str, str]:
    if val is None or not isinstance(val, bool):
        return ("UNKNOWN", "Telemetry unavailable or non-boolean.")
    return (true_status, true_msg) if val else (false_status, false_msg)


def _safe_call(client: SynologyClient, api: str, method: str, **kwargs: Any) -> tuple[dict[str, Any] | None, str | None]:
    try:
        return (client.call(api, method, **kwargs), None)
    except SynologyError as exc:
        return (None, str(exc))


def run_audit(client: SynologyClient) -> dict[str, Any]:
    """Run read-only DSM posture checks and return a structured audit report."""
    checks: list[AuditCheck] = []

    # 1. DSM Info & Temperature
    dsm_info, dsm_err = _safe_call(client, "SYNO.DSM.Info", "getinfo", version=2)
    if dsm_info is None:
        checks.append(AuditCheck("dsm-info", "system", "DSM version & thermal info", "UNKNOWN", f"Unavailable: {dsm_err}"))
    else:
        ver = dsm_info.get("version_string") or dsm_info.get("version") or "unknown"
        temp = dsm_info.get("temperature")
        temp_warn = dsm_info.get("temperature_warn")
        if temp_warn is True:
            checks.append(AuditCheck("dsm-info", "system", "DSM version & thermal info", "FAIL", f"DSM {ver}; thermal warning active (temp={temp}C)", "Inspect fans, ambient airflow, and chassis dust."))
        elif isinstance(temp, (int, float)) and temp >= 65:
            checks.append(AuditCheck("dsm-info", "system", "DSM version & thermal info", "WARN", f"DSM {ver}; elevated temp={temp}C", "Monitor cooling and fan mode in Control Panel > Hardware & Power."))
        else:
            checks.append(AuditCheck("dsm-info", "system", "DSM version & thermal info", "PASS", f"DSM {ver}; temp={temp if temp is not None else 'n/a'}C"))

    # 2. Auto Block
    autoblock, ab_err = _safe_call(client, "SYNO.Core.Security.AutoBlock", "get", version=1)
    if autoblock is None:
        checks.append(AuditCheck("sec-autoblock", "security", "Auto Block brute-force protection", "UNKNOWN", f"Unavailable: {ab_err}"))
    else:
        status, msg = _status_from_bool(
            autoblock.get("enable"),
            true_status="PASS",
            false_status="FAIL",
            true_msg="Auto Block is enabled.",
            false_msg="Auto Block is disabled.",
        )
        checks.append(AuditCheck("sec-autoblock", "security", "Auto Block brute-force protection", status, msg, "Enable Control Panel > Security > Protection > Auto Block."))

    # 3. Firewall
    firewall, fw_err = _safe_call(client, "SYNO.Core.Security.Firewall", "get", version=1)
    if firewall is None:
        checks.append(AuditCheck("sec-firewall", "security", "DSM Firewall enabled", "UNKNOWN", f"Unavailable: {fw_err}"))
    else:
        status, msg = _status_from_bool(
            firewall.get("enable"),
            true_status="PASS",
            false_status="WARN",
            true_msg="DSM Firewall is enabled.",
            false_msg="DSM Firewall is disabled.",
        )
        checks.append(AuditCheck("sec-firewall", "security", "DSM Firewall enabled", status, msg, "Enable Control Panel > Security > Firewall with least-privilege LAN rules."))

    # 4. Storage Pools & Volumes
    storage, st_err = _safe_call(client, "SYNO.Storage.CGI.Storage", "load_info", version=1)
    if storage is None:
        checks.append(AuditCheck("storage-pools", "storage", "Storage pool health", "UNKNOWN", f"Unavailable: {st_err}"))
    else:
        pools = storage.get("storagePools")
        if not isinstance(pools, list) or len(pools) == 0:
            checks.append(AuditCheck("storage-pools", "storage", "Storage pool health", "UNKNOWN", "No storagePools array returned."))
        else:
            degraded = [str(p.get("id", "pool")) for p in pools if str(p.get("status", "")).lower() not in ("normal", "healthy")]
            if degraded:
                checks.append(AuditCheck("storage-pools", "storage", "Storage pool health", "FAIL", f"Non-healthy pools: {', '.join(degraded)}", "Inspect Storage Manager immediately and verify backups before replacing drives."))
            else:
                checks.append(AuditCheck("storage-pools", "storage", "Storage pool health", "PASS", f"All {len(pools)} storage pool(s) report normal status."))

    # 5. SMART Health
    smart, sm_err = _safe_call(client, "SYNO.Storage.CGI.Smart", "get_health", version=1)
    if smart is None:
        checks.append(AuditCheck("storage-smart", "storage", "Drive SMART health", "UNKNOWN", f"Unavailable: {sm_err}"))
    else:
        disks = smart.get("disks")
        if not isinstance(disks, list) or len(disks) == 0:
            checks.append(AuditCheck("storage-smart", "storage", "Drive SMART health", "UNKNOWN", "No disks list returned."))
        else:
            bad_disks = [str(d.get("id", "disk")) for d in disks if str(d.get("status", "")).lower() not in ("normal", "healthy", "ok")]
            if bad_disks:
                checks.append(AuditCheck("storage-smart", "storage", "Drive SMART health", "FAIL", f"SMART warnings on: {', '.join(bad_disks)}", "Schedule replacement drives and verify Hyper Backup integrity."))
            else:
                checks.append(AuditCheck("storage-smart", "storage", "Drive SMART health", "PASS", f"All {len(disks)} disk(s) report healthy SMART status."))

    # 6. Hyper Backup Tasks
    backups, bk_err = _safe_call(client, "SYNO.Backup.Task", "list", version=1)
    if backups is None:
        checks.append(AuditCheck("backup-hyper", "backup", "Hyper Backup task status", "UNKNOWN", f"Unavailable: {bk_err}"))
    else:
        tasks = backups.get("task_list")
        if not isinstance(tasks, list):
            checks.append(AuditCheck("backup-hyper", "backup", "Hyper Backup task status", "UNKNOWN", "No task_list array returned."))
        elif len(tasks) == 0:
            checks.append(AuditCheck("backup-hyper", "backup", "Hyper Backup task status", "WARN", "Zero Hyper Backup tasks configured.", "Configure at least one off-site or immutable 3-2-1 Hyper Backup task."))
        else:
            failed = [str(t.get("name", "task")) for t in tasks if str(t.get("last_bkp_result", "")).lower() not in ("done", "ok", "success", "backup_ok")]
            if failed:
                checks.append(AuditCheck("backup-hyper", "backup", "Hyper Backup task status", "FAIL", f"Tasks with non-success result: {', '.join(failed)}", "Review Hyper Backup logs and verify destination capacity/credentials."))
            else:
                checks.append(AuditCheck("backup-hyper", "backup", "Hyper Backup task status", "PASS", f"All {len(tasks)} Hyper Backup task(s) succeeded."))

    # 7. Active Backup / Snapshots visibility (informational)
    snaps, sn_err = _safe_call(client, "SYNO.DisasterRecovery.Snapshot", "list", version=1)
    if snaps is None:
        checks.append(AuditCheck("backup-snapshots", "backup", "Btrfs snapshots configured", "UNKNOWN", f"Unavailable: {sn_err}"))
    else:
        snap_list = snaps.get("snapshots")
        if not isinstance(snap_list, list):
            checks.append(AuditCheck("backup-snapshots", "backup", "Btrfs snapshots configured", "UNKNOWN", "No snapshots array returned."))
        elif len(snap_list) == 0:
            checks.append(AuditCheck("backup-snapshots", "backup", "Btrfs snapshots configured", "WARN", "No Btrfs snapshots found.", "Enable Snapshot Replication with immutable retention for critical shares."))
        else:
            locked = sum(1 for s in snap_list if s.get("locked") is True)
            status = "PASS" if locked > 0 else "WARN"
            msg = f"{len(snap_list)} snapshot(s) found ({locked} immutable/locked)."
            rem = "" if locked > 0 else "Consider enabling immutable snapshots (DSM 7.2+) for ransomware resilience."
            checks.append(AuditCheck("backup-snapshots", "backup", "Btrfs snapshots configured", status, msg, rem))

    summary: dict[str, int] = {"PASS": 0, "WARN": 0, "FAIL": 0, "UNKNOWN": 0}
    for chk in checks:
        summary[chk.status] = summary.get(chk.status, 0) + 1

    return {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target_url": client.config.url,
        "summary": summary,
        "checks": [asdict(c) for c in checks],
    }


def render_audit_table(report: dict[str, Any]) -> str:
    lines = [
        f"Synology DSM Posture Audit — {report.get('generated_at', '')}",
        f"Target: {report.get('target_url', '')}",
        f"Summary: {report.get('summary', {})}",
        "",
        f"{'STATUS':<8} {'CHECK':<18} {'DETAIL'}",
        f"{'-' * 8} {'-' * 18} {'-' * 50}",
    ]
    for chk in report.get("checks", []):
        lines.append(f"{chk['status']:<8} {chk['id']:<18} {chk['detail']}")
        if chk.get("remediation"):
            lines.append(f"{'':<8} {'':<18} -> {chk['remediation']}")
    return "\n".join(lines)


def render_audit_html(report: dict[str, Any]) -> str:
    """Render an escaped self-contained HTML report."""
    esc = html.escape
    rows = []
    for chk in report.get("checks", []):
        status = str(chk.get("status", "UNKNOWN"))
        badge_cls = status.lower()
        rows.append(
            f"<tr>"
            f"<td><span class='badge {esc(badge_cls)}'>{esc(status)}</span></td>"
            f"<td><code>{esc(str(chk.get('id', '')))}</code></td>"
            f"<td>{esc(str(chk.get('title', '')))}</td>"
            f"<td>{esc(str(chk.get('detail', '')))}</td>"
            f"<td>{esc(str(chk.get('remediation', '')))}</td>"
            f"</tr>"
        )
    summary = report.get("summary", {})
    return "\n".join(
        [
            "<!doctype html>",
            "<html lang='en'><head><meta charset='utf-8'>",
            "<title>Synology DSM Posture Audit</title>",
            "<style>",
            "body{font-family:system-ui,sans-serif;margin:2rem;color:#0f172a;background:#f8fafc}",
            "table{border-collapse:collapse;width:100%;background:#fff}",
            "th,td{border:1px solid #e2e8f0;padding:.55rem .75rem;text-align:left;vertical-align:top}",
            "th{background:#f1f5f9}.badge{padding:.15rem .5rem;border-radius:4px;font-weight:600;font-size:.8rem}",
            ".pass{background:#dcfce7;color:#166534}.warn{background:#fef9c3;color:#854d0e}",
            ".fail{background:#fee2e2;color:#991b1b}.unknown{background:#e2e8f0;color:#334155}",
            "</style></head><body>",
            "<h1>Synology DSM Posture Audit</h1>",
            f"<p><strong>Generated:</strong> {esc(str(report.get('generated_at', '')))} | "
            f"<strong>Target:</strong> {esc(str(report.get('target_url', '')))}</p>",
            f"<p><strong>PASS:</strong> {int(summary.get('PASS', 0))} | "
            f"<strong>WARN:</strong> {int(summary.get('WARN', 0))} | "
            f"<strong>FAIL:</strong> {int(summary.get('FAIL', 0))} | "
            f"<strong>UNKNOWN:</strong> {int(summary.get('UNKNOWN', 0))}</p>",
            "<table><thead><tr><th>Status</th><th>ID</th><th>Check</th><th>Detail</th><th>Remediation</th></tr></thead>",
            "<tbody>",
            *rows,
            "</tbody></table></body></html>",
        ]
    )
