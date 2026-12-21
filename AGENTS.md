# titanhold-synology — Workspace Instructions (`AGENTS.md`)

Dual-use standalone repository **and** Antigravity plugin for Synology NAS devices (DSM 7.x): WebAPI (`entry.cgi` / `SYNO.*`) tooling, 2-tool MCP server, busybox `ash` Task Scheduler scripts, declarative blueprints, knowledge base, and offline verification harnesses.

## Surface Selection Order

Always prefer the safest, most auditable interface that supports the task:

1. **Official DSM WebAPI** (`SYNO.API.Info`, `SYNO.API.Auth`, `SYNO.FileStation.*`, `SYNO.DownloadStation.*`, `SYNO.SurveillanceStation.*`, `SYNO.Virtualization.*`) via `src/syno/` or `scripts/syno_*.py`.
2. **Community-Observed DSM WebAPI** (`SYNO.Core.*`, `SYNO.Storage.*`, `SYNO.Backup.*`, `SYNO.Docker.*`, `SYNO.DisasterRecovery.*`) — verify availability and version against the target NAS's live `SYNO.API.Info` response first.
3. **Read-Only DSM SSH / Task Scheduler (`sh` / busybox `ash`)** for diagnostics (`synopkg`, `synoschedtask`, `smartctl`, `mdadm`, `btrfs`), backup logs, and scheduled checks.
4. **DSM Web UI Runbooks** for UI-only or high-impact tasks (DSM major upgrades, 2FA/passkeys, dedicated service account creation, SHR pool changes, immutable snapshot policies, QuickConnect/Tailscale config).

## Mandatory Engineering & Safety Invariants

0. **Git SHA-256 Object Format**:
   - This repository uses **Git SHA-256** (`64`-character commit IDs). Never hardcode 40-character SHA-1 commit regexes in scripts or CI.

1. **`(api, method)` Read-Only Guard (Critical for Synology)**:
   - DSM routes both reads and writes through `/webapi/entry.cgi` and often uses `POST` for read-only operations. HTTP verb checks alone are **not sufficient**.
   - Every client and MCP call MUST validate `(api, method)` against the explicit read-only allowlist in `src/syno/catalog.py`. Unknown or mutating `(api, method)` pairs are blocked unless `--allow-writes` (CLI) or **both** `SYNO_MCP_ALLOW_WRITES=1` **and** `confirm_write=true` (MCP dual-lock) are set.

2. **Secret Hygiene & Zero Auto-Load in MCP**:
   - Never commit `.env`, passwords, `_sid`, `SynoToken`, OTP codes, `.dss` config backups, `*.pem` certs, serial numbers, QuickConnect IDs, or exported inventory JSON/HTML.
   - Human CLIs may read a local `.env` (`--env-file`, default `.env` if present) without mutating `os.environ` and strictly allowlisting `SYNO_*` keys (never loading security override flags like `SYNO_MCP_ALLOW_WRITES` from CWD `.env`).
   - `scripts/syno_mcp_server.py` MUST **never** auto-load CWD `.env` — pass credentials via MCP `env` or explicit `--env-file <path>`.
   - Redact `_sid`, `sid`, `passwd`, `password`, `otp_code`, `SynoToken`, `X-SYNO-TOKEN`, and `Cookie` headers in all logs, errors, and outputs.

3. **TLS Verification Stays On by Default**:
   - Prefer `SYNO_CA_BUNDLE` / `--ca-bundle <pem>` for self-signed NAS certificates. Only disable verification on a trusted LAN with explicit `--insecure-local` / `SYNO_ALLOW_INSECURE_LOCAL=1`.

4. **DSM BusyBox `ash` & Cross-Platform Rules**:
   - All scripts under `scripts/dsm/` and `scripts/snippets/*.sh` MUST be POSIX `sh` compatible with Synology BusyBox `ash` (no `[[ ... ]]`, no Bash arrays, no `set -o pipefail`, no `source`, no `local` outsidePOSIX assumptions—avoid or verify with `shellcheck -s sh`).
   - Always exit explicitly with `exit 0` (success) or non-zero (`exit 1`, `exit 2`, etc.).
   - Every script under `scripts/dsm/` must have a matching `<name>.meta.json` conforming to `schemas/script-meta.schema.json`.
   - `scripts/snippets/powershell.ps1` must parse and run cleanly on both Windows PowerShell 5.1 and PowerShell 7+.
   - All text files use BOM-free UTF-8 and LF line endings (`.editorconfig` / `.gitattributes`; CRLF only for `.bat`/`.cmd`).

5. **AI ↔ Human Parity & No `UNKNOWN -> HEALTHY`**:
   - Every MCP tool (`syno_search`, `syno_execute`) and skill in `skills/` must have a human CLI/snippet/doc equivalent recorded in `knowledge/parity-matrix.md`.
   - Audit checks in `src/syno/audit.py` MUST never coerce missing/unreadable telemetry (`UNKNOWN`) to `PASS`/`HEALTHY`.

6. **Validation Before Commit**:
   - `uv run --offline python tools/build_catalog.py` (when scripts, blueprints, or `SYNO.*` registry change)
   - `uv run --offline python tools/validate_repo.py`
   - `uv run --offline python -m unittest discover -s tests -v`
   - `shellcheck -s sh scripts/snippets/curl.sh scripts/snippets/ssh_diagnostics.sh scripts/dsm/*/*.sh scripts/_templates/template.sh`
