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
from typing import Any, BinaryIO

from . import __version__
from .catalog import search_apis
from .client import SynologyClient, SynologyError, redact_data
from .config import SynologyConfig

MAX_RESPONSE_CHARS = 32_000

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
                "http_method": {"type": "string", "enum": ["GET", "POST"], "default": "GET"},
                "confirm_write": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
    },
]


def _tool_result(payload: Any, *, is_error: bool = False) -> dict[str, Any]:
    text = json.dumps(redact_data(payload), ensure_ascii=True, indent=2)
    if len(text) > MAX_RESPONSE_CHARS:
        text = text[:MAX_RESPONSE_CHARS] + "\n... [TRUNCATED]"
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


def _handle_tool_call(name: str, arguments: dict[str, Any], config: SynologyConfig) -> dict[str, Any]:
    if name == "syno_search":
        matches = search_apis(
            str(arguments.get("query", "")),
            category=arguments.get("category"),
            official_only=bool(arguments.get("official_only", False)),
            detail=bool(arguments.get("detail", False)),
            limit=int(arguments.get("limit", 15)),
        )
        return _tool_result({"count": len(matches), "results": matches})

    if name == "syno_execute":
        api = str(arguments.get("api", ""))
        method = str(arguments.get("method", ""))
        confirm_write = bool(arguments.get("confirm_write", False))
        http_method = str(arguments.get("http_method", "GET"))
        version = arguments.get("version")
        cgi_path = arguments.get("cgi_path")
        params = arguments.get("params") if isinstance(arguments.get("params"), dict) else None

        try:
            with SynologyClient(config) as client:
                data = client.call(
                    api,
                    method,
                    version=int(version) if version is not None else None,
                    cgi_path=str(cgi_path) if cgi_path else None,
                    params=params,
                    http_method=http_method,
                    confirm_write=confirm_write,
                )
            return _tool_result({"api": api, "method": method, "data": data})
        except (SynologyError, ValueError) as exc:
            return _tool_result({"error": str(exc)}, is_error=True)

    return _tool_result({"error": f"Unknown tool: {name}"}, is_error=True)


def handle_jsonrpc_message(msg: Any, config: SynologyConfig) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 request/notification dict and return a response or None."""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}

    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

    # Notifications have no id
    if "id" not in msg:
        return None

    if method == "initialize":
        proto = params.get("protocolVersion") or "2024-11-05"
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
        name = str(params.get("name", ""))
        args = params.get("arguments")
        if not isinstance(args, dict):
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "arguments must be an object"}}
        return {"jsonrpc": "2.0", "id": req_id, "result": _handle_tool_call(name, args, config)}

    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def serve_stdio(config: SynologyConfig, *, stdin: BinaryIO | None = None, stdout: BinaryIO | None = None) -> int:
    """Line-delimited JSON-RPC 2.0 loop resilient to UTF-8 BOM and Windows cp1252."""
    in_stream = stdin if stdin is not None else sys.stdin.buffer
    out_stream = stdout if stdout is not None else sys.stdout.buffer

    first = True
    for raw_line in in_stream:
        if first:
            first = False
            if raw_line.startswith(b"\xef\xbb\xbf"):
                raw_line = raw_line[3:]
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            resp: dict[str, Any] | None = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error"},
            }
        else:
            resp = handle_jsonrpc_message(msg, config)
        if resp is not None:
            encoded = (json.dumps(resp, ensure_ascii=True) + "\n").encode("ascii")
            out_stream.write(encoded)
            out_stream.flush()
    return 0
