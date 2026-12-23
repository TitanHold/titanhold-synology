# Authentication, TLS & Security Hygiene

- **Dedicated accounts**: Disable or restrict default `admin`. Use a dedicated least-privilege automation account for monitoring scripts and enable 2FA on all interactive admin accounts.
- **Passwords & tokens**: Store credentials in gitignored `.env` or OS/MCP process environment variables. Never log or commit `passwd`, `_sid`, `SynoToken`, `otp_code`, or `.dss` configuration backups.
- **MCP `.env` safety**: `scripts/syno_mcp_server.py` never auto-loads CWD `.env` to protect against untrusted workspaces.
- **TLS pinning**: Default DSM certificates are self-signed. Export the NAS cert (or use your internal CA / ACME cert) and set `SYNO_CA_BUNDLE` rather than leaving TLS verification disabled.
- **Network posture**: Enable **Auto Block**, **DoS protection**, and **DSM Firewall** restricted to management LAN/VPN subnets. Avoid exposing DSM ports (`5000`/`5001`) directly to the public internet.
- **Task output exposure**: `SYNO.Core.TaskScheduler.get_output` is read-only but returns task script stdout/stderr, which may contain secrets, tokens, or sensitive paths. Avoid forwarding untrusted or credential-handling task outputs into logs or LLM context.
