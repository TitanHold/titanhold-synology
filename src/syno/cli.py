"""Unified CLI helpers and subcommand entrypoints for scripts/syno*.py."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

from .audit import render_audit_html, render_audit_table, run_audit
from .catalog import search_apis
from .client import SynologyClient, SynologyError, redact_data, redact_text
from .config import is_loopback_host, load_config
from .mcp_server import serve_stdio
from .mock_server import (
    DEFAULT_MOCK_PASS,
    DEFAULT_MOCK_USER,
    SCENARIOS,
    MockSynologyServer,
    MockSynologyState,
    run_self_test,
)


def _add_common_conn_args(parser: argparse.ArgumentParser, *, auto_env_default: bool = True) -> None:
    env_group = parser.add_mutually_exclusive_group()
    env_group.add_argument("--env-file", default=None, help="Explicit .env file path (overrides default .env lookup).")
    env_group.add_argument("--no-env-file", action="store_true", help="Disable auto-loading CWD .env file.")
    parser.add_argument("--url", default=None, help="DSM base URL (e.g. https://127.0.0.1:5001).")
    parser.add_argument("--ca-bundle", default=None, help="PEM CA bundle or exported NAS certificate path.")
    parser.add_argument("--insecure-local", action="store_true", help="Disable TLS verification (trusted LAN only).")
    parser.add_argument("--timeout", type=float, default=None, help="HTTP timeout in seconds (1-120).")
    parser.set_defaults(_auto_env=auto_env_default)


def _config_from_args(args: argparse.Namespace, *, allow_writes: bool = False):
    return load_config(
        env_file=args.env_file,
        auto_load_cwd_env=bool(getattr(args, "_auto_env", True)) and args.env_file is None and not args.no_env_file,
        url_override=args.url,
        ca_bundle_override=args.ca_bundle,
        insecure_local_override=True if args.insecure_local else None,
        allow_writes_override=True if allow_writes else None,
        timeout_override=args.timeout,
    )


def _emit_json(data: Any, *, extra_secrets: tuple[str, ...] = ()) -> None:
    print(json.dumps(redact_data(data, extra_secrets), ensure_ascii=True, indent=2))


def cmd_health_check(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check Synology DSM config readiness (offline by default).")
    _add_common_conn_args(parser)
    parser.add_argument("--online", action="store_true", help="Probe SYNO.API.Info (and SYNO.DSM.Info if creds set).")
    args = parser.parse_args(argv)
    try:
        cfg = _config_from_args(args)
    except (ValueError, OSError) as exc:
        _emit_json({"mode": "offline", "status": "error", "error": str(exc)})
        return 1
    summary = cfg.public_summary()
    if not args.online:
        _emit_json({"mode": "offline", "config": summary})
        return 0
    secrets = (cfg.password, cfg.otp_code, cfg.device_id)
    try:
        with SynologyClient(cfg) as client:
            secrets = client._known_secrets()
            info = client.call("SYNO.API.Info", "query", version=1, params={"query": "SYNO.API.Auth,SYNO.DSM.Info"})
            dsm = client.call("SYNO.DSM.Info", "getinfo", version=2) if client.authenticated else None
        _emit_json(
            {"mode": "online", "status": "ok", "config": summary, "api_info": info, "dsm_info": dsm},
            extra_secrets=secrets,
        )
        return 0
    except (SynologyError, ValueError) as exc:
        _emit_json({"mode": "online", "status": "error", "error": redact_text(str(exc), secrets)}, extra_secrets=secrets)
        return 1


def cmd_search(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Search the offline curated SYNO.* API registry (human equivalent of syno_search).")
    parser.add_argument("--query", default="", help="Space-separated search terms.")
    parser.add_argument("--category", default=None)
    parser.add_argument("--official-only", action="store_true")
    parser.add_argument("--detail", action="store_true")
    parser.add_argument("--limit", type=int, default=15)
    args = parser.parse_args(argv)
    results = search_apis(
        args.query,
        category=args.category,
        official_only=args.official_only,
        detail=args.detail,
        limit=args.limit,
    )
    _emit_json({"count": len(results), "results": results})
    return 0


def cmd_request(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Execute a DSM WebAPI call (human equivalent of syno_execute; read-only by default).")
    _add_common_conn_args(parser)
    parser.add_argument("--api", required=True)
    parser.add_argument("--method", required=True)
    parser.add_argument("--version", type=int, default=None)
    parser.add_argument("--cgi-path", default=None)
    parser.add_argument("--params", default="{}", help="JSON object of additional query/form parameters.")
    parser.add_argument(
        "--http-method",
        choices=["GET", "POST"],
        default=None,
        help="HTTP verb (defaults to POST for authenticated calls and GET for SYNO.API.Info).",
    )
    parser.add_argument("--allow-writes", action="store_true", help="Explicitly permit mutating or unallowlisted (api, method) calls.")
    args = parser.parse_args(argv)
    secrets: tuple[str, ...] = ()
    try:
        params = json.loads(args.params)
        if not isinstance(params, dict):
            raise ValueError("--params must be a JSON object")
        cfg = _config_from_args(args, allow_writes=args.allow_writes)
        secrets = (cfg.password, cfg.otp_code, cfg.device_id)
        client = SynologyClient(cfg)
        try:
            safe_api, safe_method, safe_cgi = client.assert_call_allowed(
                args.api,
                args.method,
                cgi_path=args.cgi_path,
                confirm_write=args.allow_writes,
            )
            if safe_api != "SYNO.API.Info" and cfg.has_credentials():
                client.login()
            secrets = client._known_secrets()
            data = client.call(
                safe_api,
                safe_method,
                version=args.version,
                cgi_path=safe_cgi,
                params=params,
                http_method=args.http_method,
                confirm_write=args.allow_writes,
            )
        finally:
            client.logout()
        _emit_json({"api": safe_api, "method": safe_method, "data": data}, extra_secrets=secrets)
        return 0
    except (SynologyError, ValueError, OSError, json.JSONDecodeError) as exc:
        _emit_json({"error": redact_text(str(exc), secrets)}, extra_secrets=secrets)
        return 1


def cmd_inventory(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Collect read-only Synology DSM inventory.")
    _add_common_conn_args(parser)
    parser.add_argument("--format", choices=["json", "table"], default="table")
    args = parser.parse_args(argv)
    secrets: tuple[str, ...] = ()
    try:
        cfg = _config_from_args(args)
        secrets = (cfg.password, cfg.otp_code, cfg.device_id)
        with SynologyClient(cfg) as client:
            secrets = client._known_secrets()
            inventory: dict[str, Any] = {}
            for key, api, method, ver in (
                ("dsm_info", "SYNO.DSM.Info", "getinfo", 2),
                ("storage", "SYNO.Storage.CGI.Storage", "load_info", 1),
                ("shares", "SYNO.Core.Share", "list", 1),
                ("packages", "SYNO.Core.Package", "list", 1),
                ("containers", "SYNO.Docker.Container", "list", 1),
            ):
                try:
                    inventory[key] = client.call(api, method, version=ver)
                except SynologyError as exc:
                    inventory[key] = {"_unavailable": redact_text(str(exc), secrets)}
        if args.format == "json":
            _emit_json(inventory, extra_secrets=secrets)
        else:
            info = inventory.get("dsm_info", {})
            if isinstance(info, dict) and "_unavailable" in info:
                print(f"dsm_info: UNKNOWN ({info['_unavailable']})")
            elif isinstance(info, dict):
                print(f"Model: {info.get('model', 'UNKNOWN')} | DSM: {info.get('version_string', 'UNKNOWN')}")
            else:
                print("dsm_info: UNKNOWN")
            storage_val = inventory.get("storage", {})
            if isinstance(storage_val, dict) and "_unavailable" in storage_val:
                print(f"storage: UNKNOWN ({storage_val['_unavailable']})")
            elif isinstance(storage_val, dict):
                parts: list[str] = []
                for subkey, label in (("storagePools", "pool(s)"), ("volumes", "volume(s)"), ("disks", "disk(s)")):
                    sub = storage_val.get(subkey)
                    if isinstance(sub, list):
                        parts.append(f"{len(sub)} {label}")
                print(f"storage: {', '.join(parts)}" if parts else "storage: UNKNOWN")
            else:
                print("storage: UNKNOWN")
            for section in ("shares", "packages", "containers"):
                val = inventory.get(section, {})
                if isinstance(val, dict) and "_unavailable" in val:
                    print(f"{section}: UNKNOWN ({val['_unavailable']})")
                elif isinstance(val, dict) and section in val and isinstance(val[section], list):
                    print(f"{section}: {len(val[section])} item(s)")
                else:
                    print(f"{section}: UNKNOWN")
        return 0
    except (SynologyError, ValueError, OSError) as exc:
        _emit_json({"error": redact_text(str(exc), secrets)}, extra_secrets=secrets)
        return 1


def cmd_audit(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run a read-only Synology DSM posture audit.")
    _add_common_conn_args(parser)
    parser.add_argument("--format", choices=["table", "json"], default="table")
    parser.add_argument("--html-out", default=None, help="Optional path to write escaped HTML report.")
    parser.add_argument(
        "--fail-on",
        choices=["never", "fail", "warn", "unknown"],
        default="never",
        help="Exit 1 if summary includes findings at or above threshold: fail (FAIL), warn (FAIL/WARN), or unknown (FAIL/WARN/UNKNOWN).",
    )
    args = parser.parse_args(argv)
    secrets: tuple[str, ...] = ()
    try:
        cfg = _config_from_args(args)
        secrets = (cfg.password, cfg.otp_code, cfg.device_id)
        with SynologyClient(cfg) as client:
            secrets = client._known_secrets()
            report = run_audit(client)
        if args.html_out:
            out_path = Path(args.html_out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(render_audit_html(report), encoding="utf-8")
        if args.format == "json":
            _emit_json(report, extra_secrets=secrets)
        else:
            print(render_audit_table(report))
        summary = report.get("summary", {}) if isinstance(report, dict) else {}
        fail_count = int(summary.get("FAIL", 0))
        warn_count = int(summary.get("WARN", 0))
        unknown_count = int(summary.get("UNKNOWN", 0))
        if args.fail_on == "fail" and fail_count > 0:
            return 1
        if args.fail_on == "warn" and (fail_count > 0 or warn_count > 0):
            return 1
        if args.fail_on == "unknown" and (fail_count > 0 or warn_count > 0 or unknown_count > 0):
            return 1
        return 0
    except (SynologyError, ValueError, OSError) as exc:
        _emit_json({"error": redact_text(str(exc), secrets)}, extra_secrets=secrets)
        return 1


def cmd_mcp(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the 2-tool stdio JSON-RPC 2.0 Synology MCP server.")
    _add_common_conn_args(parser, auto_env_default=False)
    args = parser.parse_args(argv)
    try:
        cfg = load_config(
            env_file=args.env_file,
            auto_load_cwd_env=False,  # Safety: MCP server NEVER auto-loads CWD .env
            url_override=args.url,
            ca_bundle_override=args.ca_bundle,
            insecure_local_override=True if args.insecure_local else None,
            timeout_override=args.timeout,
        )
    except (ValueError, OSError) as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=True), file=sys.stderr)
        return 2
    return serve_stdio(cfg)


def cmd_mock_server(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run a loopback real-TLS Mock Synology DSM 7.x simulator.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5443)
    parser.add_argument("--scenario", choices=list(SCENARIOS), default="healthy", help="Simulation scenario preset.")
    parser.add_argument("--username", default=DEFAULT_MOCK_USER)
    parser.add_argument("--password", default=DEFAULT_MOCK_PASS)
    parser.add_argument("--cert-out", default=None, help="Optional path to copy the ephemeral self-signed PEM cert.")
    parser.add_argument("--self-test", action="store_true", help="Run all scenarios & 28 APIs offline and exit.")
    args = parser.parse_args(argv)
    if args.self_test:
        res = run_self_test()
        _emit_json(res)
        return 0
    if not is_loopback_host(args.host):
        print(
            json.dumps(
                {"error": f"Refusing non-loopback --host {args.host!r}; use 127.0.0.1, localhost, or ::1."},
                ensure_ascii=True,
            ),
            file=sys.stderr,
        )
        return 2
    state = MockSynologyState(username=args.username, password=args.password, scenario=args.scenario)
    with MockSynologyServer(host=args.host, port=args.port, state=state, cert_out=args.cert_out) as srv:
        info: dict[str, Any] = {
            "url": srv.url,
            "ca_bundle": str(srv.cert_path),
            "scenario": args.scenario,
            "username": args.username,
            "password_set": bool(args.password),
            "otp_required": bool(state.otp_required),
        }
        print(json.dumps(info, ensure_ascii=True), flush=True)
        try:
            import time

            while True:
                time.sleep(1.0)
        except KeyboardInterrupt:
            pass
    return 0


SUBCOMMANDS = {
    "health-check": cmd_health_check,
    "search": cmd_search,
    "request": cmd_request,
    "inventory": cmd_inventory,
    "audit": cmd_audit,
    "mcp": cmd_mcp,
    "mock-server": cmd_mock_server,
}


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help"):
        print("usage: syno.py <command> [args...]")
        print("commands:", ", ".join(sorted(SUBCOMMANDS)))
        return 0
    cmd = args[0]
    fn = SUBCOMMANDS.get(cmd)
    if fn is None:
        print(f"Unknown command: {cmd}. Available: {', '.join(sorted(SUBCOMMANDS))}", file=sys.stderr)
        return 2
    return fn(args[1:])
