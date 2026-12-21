---
name: syno-webapi
description: Use when querying or scripting Synology DSM 7.x WebAPI endpoints (entry.cgi, query.cgi, SYNO.API.Info, SYNO.API.Auth, _sid, SynoToken, OTP), searching the SYNO.* registry, or running the syno_search/syno_execute MCP tools.
---

# Synology DSM WebAPI

## Workflow

1. Discover installed APIs and versions using `SYNO.API.Info.query` before calling any community-observed `SYNO.*` interface.
2. Search locally first with `scripts/syno_search.py` (or MCP `syno_search`) — no credentials required.
3. Run read-only calls with `scripts/syno_request.py` (or MCP `syno_execute`).
4. Enforce `(api, method)` allowlisting — HTTP verbs alone do not protect `/webapi/entry.cgi`.

## References

- [DSM WebAPI Guide](../../knowledge/dsm-webapi.md)
- [Auth & Security](../../knowledge/auth-and-security.md)
- [MCP Architecture](../../knowledge/mcp-architecture-design.md)
- [Troubleshooting & Error Codes](../../knowledge/troubleshooting-and-errors.md)
