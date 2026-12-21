# Compact 2-Tool MCP Architecture (`syno_search` + `syno_execute`)

Implemented in [src/syno/mcp_server.py](../src/syno/mcp_server.py) and [scripts/syno_mcp_server.py](../scripts/syno_mcp_server.py) with zero third-party dependencies over stdio JSON-RPC 2.0.

## Why 2 Tools Instead of 100+

Synology DSM exposes dozens to hundreds of `SYNO.*` namespaces whose availability and version ranges vary by installed packages and DSM release. Exposing one MCP tool per API wastes prompt tokens and drifts across firmware.

1. **`syno_search`** (offline, no credentials): queries `src/syno/catalog.py` by keyword, category, or `official_only` flag, returning compact cards (or full notes/params with `detail=true`).
2. **`syno_execute`** (guarded): executes a single `SYNO.*` call via `SynologyClient.call()` with:
   - Exact `(api, method)` read-only allowlisting (HTTP verb checks alone are unsafe for `entry.cgi`).
   - Dual-lock writes: BOTH `SYNO_MCP_ALLOW_WRITES=1` in server process env AND `confirm_write: true` in the call.
   - Zero auto-loading of CWD `.env` files.
   - Secret redaction (`passwd`, `_sid`, `SynoToken`, `otp_code`, `Cookie`, etc.).
   - `ensure_ascii=True` JSON output for Windows `cp1252` stdio resilience.
   - Bounded response truncation (`32,000` chars) and leading UTF-8 BOM stripping.
