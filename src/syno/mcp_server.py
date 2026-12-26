"""Compact 2-tool stdio JSON-RPC 2.0 MCP server for Synology DSM 7.x.

Exposes strictly:
- syno_search: offline lookup over the curated SYNO.* API registry (no credentials required)
- syno_execute: structured DSM WebAPI call guarded by BOTH the (api, method) read-only allowlist
  AND dual-lock writes (SYNO_MCP_ALLOW_WRITES=1 in server env AND confirm_write=true arg).

Never auto-loads CWD .env files; uses ensure_ascii=True for Windows cp1252 stdio safety.
"""

from __future__ import annotations

import json
import sys
from typing import Any, BinaryIO, Callable

from . import __version__
from .catalog import is_read_only_call, search_apis
from .client import SynologyApiError, SynologyClient, SynologyError, redact_data, redact_text
from .config import SynologyConfig

MAX_RESPONSE_CHARS = 32_000
MAX_LINE_BYTES = 1 * 1024 * 1024  # 1 MiB
_VALID_CATEGORIES = frozenset({"core", "system", "network", "security", "tasks", "storage", "backup", "containers", "apps"})
_VALID_HTTP_METHODS = frozenset({"GET", "POST"})
_SEARCH_ALLOWED_KEYS = frozenset({"query", "category", "official_only", "detail", "limit"})
_EXECUTE_ALLOWED_KEYS = frozenset({"api", "method", "version", "cgi_path", "params", "http_method", "confirm_write"})

TOOLS: list[dict[str, Any]] = [
    {
        "name": "syno_search",
        "description": "Search the offline curated Synology DSM 7.x SYNO.* API registry (no credentials required).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Keywords matching API name, category, method, or summary."},
                "category": {
                    "type": "string",
                    "enum": ["core", "system", "network", "security", "tasks", "storage", "backup", "containers", "apps"],
                },
                "official_only": {"type": "boolean", "default": False},
                "detail": {"type": "boolean", "default": False},
                "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 15},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "syno_execute",
        "description": (
            "Execute a single Synology DSM WebAPI call using explicit (api, method) read-only gating. "
            "Mutations require BOTH SYNO_MCP_ALLOW_WRITES=1 in the server environment AND confirm_write=true."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["api", "method"],
            "properties": {
                "api": {"type": "string", "description": "DSM API name, e.g. SYNO.DSM.Info"},
                "method": {"type": "string", "description": "DSM method name, e.g. getinfo"},
                "version": {"type": "integer", "minimum": 1, "maximum": 20},
                "cgi_path": {"type": "string", "description": "Optional CGI path (defaults to registry or entry.cgi)"},
                "params": {"type": "object", "description": "Optional query/form parameters"},
                "http_method": {
                    "type": "string",
                    "enum": ["GET", "POST"],
                    "default": "POST",
                    "description": "HTTP verb (POST required for authenticated calls; GET allowed only for unauthenticated SYNO.API.Info).",
                },
                "confirm_write": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
    },
]


def _best_list_prefix(build_obj: Callable[[int], dict[str, Any]], total: int, max_chars: int) -> str | None:
    zero_text = json.dumps(build_obj(0), ensure_ascii=True)
    if len(zero_text) > max_chars:
        return None
    lo, hi = 0, total
    best = zero_text
    while lo <= hi:
        mid = (lo + hi) // 2
        cand = json.dumps(build_obj(mid), ensure_ascii=True)
        if len(cand) <= max_chars:
            best = cand
            lo = mid + 1
        else:
            hi = mid - 1
    return best


def _truncate_json_payload(safe_payload: Any, original_chars: int, max_chars: int) -> str:
    if isinstance(safe_payload, dict):
        if isinstance(safe_payload.get("results"), list):
            items = safe_payload["results"]
            trunc = _best_list_prefix(
                lambda k: {
                    **safe_payload,
                    "results": items[:k],
                    "truncated": True,
                    "original_chars": original_chars,
                    "total_items": len(items),
                    "returned_items": k,
                },
                len(items),
                max_chars,
            )
            if trunc is not None:
                return trunc
        data_val = safe_payload.get("data")
        if isinstance(data_val, dict):
            list_fields = [(k, v) for k, v in data_val.items() if isinstance(v, list) and v]
            if list_fields:
                target_key, items = max(list_fields, key=lambda kv: len(json.dumps(kv[1], ensure_ascii=True)))
                trunc = _best_list_prefix(
                    lambda k: {
                        **safe_payload,
                        "data": {**data_val, target_key: items[:k]},
                        "truncated": True,
                        "truncated_field": f"data.{target_key}",
                        "original_chars": original_chars,
                        "total_items": len(items),
                        "returned_items": k,
                    },
                    len(items),
                    max_chars,
                )
                if trunc is not None:
                    return trunc

    full_compact = json.dumps(safe_payload, ensure_ascii=True)
    lo, hi = 0, len(full_compact)
    best = json.dumps({"truncated": True, "original_chars": original_chars, "preview": ""}, ensure_ascii=True)
    while lo <= hi:
        mid = (lo + hi) // 2
        cand = json.dumps(
            {"truncated": True, "original_chars": original_chars, "preview": full_compact[:mid]},
            ensure_ascii=True,
        )
        if len(cand) <= max_chars:
            best = cand
            lo = mid + 1
        else:
            hi = mid - 1
    return best


def _tool_result(
    payload: Any,
    *,
    is_error: bool = False,
    extra_secrets: tuple[str, ...] = (),
    max_chars: int = MAX_RESPONSE_CHARS,
) -> dict[str, Any]:
    safe_payload = redact_data(payload, extra_secrets)
    text = json.dumps(safe_payload, ensure_ascii=True, indent=2)
    if len(text) > max_chars:
        text = _truncate_json_payload(safe_payload, len(text), max_chars)
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


def _require_bool(arguments: dict[str, Any], key: str, default: bool = False) -> bool:
    if key not in arguments:
        return default
    val = arguments[key]
    if type(val) is not bool:
        raise ValueError(f"Argument {key!r} must be a boolean")
    return val


def _require_int(arguments: dict[str, Any], key: str, *, minimum: int, maximum: int, default: int | None = None) -> int | None:
    if key not in arguments:
        return default
    val = arguments[key]
    if type(val) is not int:
        raise ValueError(f"Argument {key!r} must be an integer")
    if not (minimum <= val <= maximum):
        raise ValueError(f"Argument {key!r} must be between {minimum} and {maximum}")
    return val


def _require_str(
    arguments: dict[str, Any],
    key: str,
    *,
    required: bool = False,
    non_empty: bool = False,
    default: str | None = None,
) -> str | None:
    if key not in arguments:
        if required:
            raise ValueError(f"Missing required argument {key!r}")
        return default
    val = arguments[key]
    if type(val) is not str:
        raise ValueError(f"Argument {key!r} must be a string")
    if non_empty and not val.strip():
        raise ValueError(f"Argument {key!r} must be a non-empty string")
    return val


def _handle_tool_call(
    name: str,
    arguments: dict[str, Any],
    config: SynologyConfig,
    *,
    client: SynologyClient | None = None,
) -> dict[str, Any]:
    if name == "syno_search":
        extra = set(arguments.keys()) - _SEARCH_ALLOWED_KEYS
        if extra:
            return _tool_result({"error": f"Unexpected argument(s): {', '.join(sorted(extra))}"}, is_error=True)
        try:
            query = _require_str(arguments, "query", default="")
            category = _require_str(arguments, "category", default=None)
            if category is not None and category not in _VALID_CATEGORIES:
                raise ValueError(f"Argument 'category' must be one of: {', '.join(sorted(_VALID_CATEGORIES))}")
            official_only = _require_bool(arguments, "official_only", False)
            detail = _require_bool(arguments, "detail", False)
            limit = _require_int(arguments, "limit", minimum=1, maximum=50, default=15)
            assert query is not None and limit is not None
        except ValueError as exc:
            return _tool_result({"error": str(exc)}, is_error=True)

        matches = search_apis(
            query,
            category=category,
            official_only=official_only,
            detail=detail,
            limit=limit,
        )
        return _tool_result({"count": len(matches), "results": matches})

    if name == "syno_execute":
        extra = set(arguments.keys()) - _EXECUTE_ALLOWED_KEYS
        if extra:
            return _tool_result({"error": f"Unexpected argument(s): {', '.join(sorted(extra))}"}, is_error=True)
        try:
            api = _require_str(arguments, "api", required=True, non_empty=True)
            method = _require_str(arguments, "method", required=True, non_empty=True)
            confirm_write = _require_bool(arguments, "confirm_write", False)
            http_method = _require_str(arguments, "http_method", default=None)
            if http_method is not None and http_method not in _VALID_HTTP_METHODS:
                raise ValueError("Argument 'http_method' must be 'GET' or 'POST'")
            version = _require_int(arguments, "version", minimum=1, maximum=20, default=None)
            cgi_path = _require_str(arguments, "cgi_path", non_empty=True, default=None)
            params: dict[str, Any] | None = None
            if "params" in arguments:
                raw_params = arguments["params"]
                if type(raw_params) is not dict:
                    raise ValueError("Argument 'params' must be an object")
                if not all(type(k) is str for k in raw_params.keys()):
                    raise ValueError("Argument 'params' keys must be strings")
                params = raw_params
            assert api is not None and method is not None
        except ValueError as exc:
            return _tool_result({"error": str(exc)}, is_error=True)

        owns_client = client is None
        active_client: SynologyClient | None = client
        try:
            if active_client is None:
                active_client = SynologyClient(config)
            safe_api, safe_method, safe_cgi = active_client.assert_call_allowed(
                api,
                method,
                cgi_path=cgi_path,
                confirm_write=confirm_write,
            )
            if http_method == "GET" and safe_api != "SYNO.API.Info":
                raise ValueError("http_method='GET' is permitted only for unauthenticated SYNO.API.Info calls; use 'POST'.")
            if safe_api != "SYNO.API.Info" and not active_client.authenticated and config.has_credentials():
                active_client.login()
            try:
                data = active_client.call(
                    safe_api,
                    safe_method,
                    version=version,
                    cgi_path=safe_cgi,
                    params=params,
                    http_method=http_method,
                    confirm_write=confirm_write,
                )
            except SynologyApiError as exc:
                if (
                    exc.code in (106, 107, 119)
                    and safe_api != "SYNO.API.Info"
                    and config.has_credentials()
                    and is_read_only_call(safe_api, safe_method)
                ):
                    active_client.login()
                    data = active_client.call(
                        safe_api,
                        safe_method,
                        version=version,
                        cgi_path=safe_cgi,
                        params=params,
                        http_method=http_method,
                        confirm_write=confirm_write,
                    )
                else:
                    raise
            return _tool_result(
                {"api": safe_api, "method": safe_method, "data": data},
                extra_secrets=active_client._known_secrets(),
            )
        except (SynologyError, ValueError) as exc:
            secrets = active_client._known_secrets() if active_client is not None else (
                config.password,
                config.otp_code,
                config.device_id,
            )
            return _tool_result({"error": redact_text(str(exc), secrets)}, is_error=True, extra_secrets=secrets)
        finally:
            if owns_client and active_client is not None:
                active_client.logout()

    return _tool_result({"error": f"Unknown tool: {name}"}, is_error=True)


def handle_jsonrpc_message(
    msg: Any,
    config: SynologyConfig,
    *,
    client: SynologyClient | None = None,
) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 request/notification dict and return a response or None."""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}

    req_id = msg.get("id")
    method = msg.get("method")
    raw_params = msg.get("params")

    # Notifications have no id
    if "id" not in msg:
        return None

    if type(method) is not str:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32600, "message": "Invalid Request"}}
    if raw_params is None:
        params: dict[str, Any] = {}
    elif isinstance(raw_params, dict):
        params = raw_params
    else:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "params must be an object"}}

    if method == "initialize":
        proto = params.get("protocolVersion") if type(params.get("protocolVersion")) is str else "2024-11-05"
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": proto,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "titanhold-synology", "version": __version__},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments")
        if type(name) is not str or not name:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "name must be a non-empty string"}}
        if type(args) is not dict:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "arguments must be an object"}}
        return {"jsonrpc": "2.0", "id": req_id, "result": _handle_tool_call(name, args, config, client=client)}

    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def _drain_line(stream: BinaryIO) -> None:
    while True:
        chunk = stream.readline(MAX_LINE_BYTES)
        if not chunk or chunk.endswith(b"\n"):
            return


def serve_stdio(config: SynologyConfig, *, stdin: BinaryIO | None = None, stdout: BinaryIO | None = None) -> int:
    """Line-delimited JSON-RPC 2.0 loop resilient to UTF-8 BOM, oversized lines, and Windows cp1252."""
    in_stream = stdin if stdin is not None else sys.stdin.buffer
    out_stream = stdout if stdout is not None else sys.stdout.buffer

    client = SynologyClient(config)
    first = True
    try:
        while True:
            raw_line = in_stream.readline(MAX_LINE_BYTES + 1)
            if not raw_line:
                break
            if first:
                first = False
                if raw_line.startswith(b"\xef\xbb\xbf"):
                    raw_line = raw_line[3:]
            if len(raw_line) > MAX_LINE_BYTES and not raw_line.endswith(b"\n"):
                _drain_line(in_stream)
                resp: dict[str, Any] | None = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": f"Request line exceeds {MAX_LINE_BYTES} bytes limit"},
                }
            elif len(raw_line) > MAX_LINE_BYTES:
                resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": f"Request line exceeds {MAX_LINE_BYTES} bytes limit"},
                }
            else:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line.decode("utf-8", errors="replace"))
                except json.JSONDecodeError:
                    resp = {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": "Parse error"},
                    }
                else:
                    try:
                        resp = handle_jsonrpc_message(msg, config, client=client)
                    except Exception as exc:  # noqa: BLE001
                        req_id = msg.get("id") if isinstance(msg, dict) and "id" in msg else None
                        resp = {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": -32603,
                                "message": redact_text(f"Internal error: {exc}", client._known_secrets()),
                            },
                        }
            if resp is not None:
                encoded = (json.dumps(resp, ensure_ascii=True) + "\n").encode("ascii")
                out_stream.write(encoded)
                out_stream.flush()
    finally:
        client.logout()
    return 0
