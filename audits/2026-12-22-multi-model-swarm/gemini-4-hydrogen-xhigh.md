# Security, Architecture & Invariant Audit — `titanhold-synology`

- **Model ID:** `gemini-4-hydrogen-xhigh`
- **Audit Date:** `2026-12-22`
- **Repository:** `titanhold-synology`
- **HEAD Commit (SHA-256):** `0efef932648160a0ee15bd647977e6fce1434e5d20792c8861643b0fa49345a3`
- **Executive Verdict:** `CONDITIONAL GO`
- **Overall Score:** `74/100`

---

## 1. Executive Summary & Audit Scope

`titanhold-synology` provides a zero-dependency Python 3.11+ DSM 7.x WebAPI client (`src/syno/`), a 2-tool stdio JSON-RPC 2.0 MCP server (`syno_search` and `syno_execute`), read-only DSM posture auditing (`src/syno/audit.py`), a real-TLS loopback DSM 7.x mock simulator (`src/syno/mock_server.py`), BusyBox `ash` Task Scheduler/SSH scripts (`scripts/dsm/`), PowerShell/curl snippets (`scripts/snippets/`), declarative blueprints (`blueprints/`), and offline validation tooling (`tools/`).

### Audit Scope
- **Core Python & MCP:** Inspected all modules under `src/syno/` (`__init__.py`, `config.py`, `catalog.py`, `client.py`, `audit.py`, `mcp_server.py`, `cli.py`, `mock_server.py`) and all CLI entrypoints (`scripts/syno*.py`).
- **Shell & PowerShell Scripts:** Inspected all 5 scripts under `scripts/dsm/`, `scripts/_templates/template.sh`, `scripts/snippets/{curl.sh,powershell.ps1,ssh_diagnostics.sh}`, and all `.meta.json` descriptors.
- **Schemas, Blueprints, Docs, CI & Tests:** Inspected `schemas/`, `blueprints/`, `skills/`, `knowledge/`, `docs/`, `tools/{validate_repo.py,build_catalog.py}`, `.github/workflows/ci.yml`, `PSScriptAnalyzerSettings.psd1`, and all 5 test modules in `tests/`.
- **Runtime Verification:** Ran `uv run --offline python -B -m unittest discover -s tests -v`, `tools/validate_repo.py`, and `tools/build_catalog.py --check` read-only.

While the `(api, method)` allowlist concept, zero-CWD `.env` isolation in MCP, and real-TLS loopback simulator are strong foundations, the audit uncovered three **High** security/robustness issues in the MCP input handling, plaintext `http://` / unchecked redirect handling, and `cgi_path` / parameter-override enforcement, plus unclosed `HTTPError` socket leaks observed during the test run (`6 ResourceWarning`s) and an `UNKNOWN -> PASS` coercion edge case in `audit.py`.

---

## 2. Findings Summary Table

| ID | Severity | Category | File(s) | Summary |
| :--- | :--- | :--- | :--- | :--- |
| `S-01` | High | MCP Input Validation / Gate Bypass | `src/syno/mcp_server.py` | `bool(arguments.get("confirm_write"))` coerces `"false"`/`"0"` to `True`, and unguarded `int()` calls in `syno_search`/`syno_execute` crash `serve_stdio`. |
| `S-02` | High | Transport Security / Redirect SSRF | `src/syno/config.py`, `src/syno/client.py` | Plaintext `http://` is permitted on any host without opt-in, and `urlopen()` follows 3xx redirects and honors env proxies without restriction. |
| `S-03` | High | Allowlist Enforcement / Param Smuggling | `src/syno/client.py` | Arbitrary `cgi_path` overrides `entry.path` even in read-only mode, and reserved param filtering (`api`, `method`, `_sid`) is case-sensitive. |
| `S-04` | Medium | Resource Leak (`SSLSocket` FD) | `src/syno/client.py`, `src/syno/mock_server.py` | `except HTTPError` never calls `exc.close()`, causing 6 `ResourceWarning: unclosed <ssl.SSLSocket>` leaks reproduced in `test_mock_simulation.py`. |
| `S-05` | Medium | Secret Redaction & Exposure | `src/syno/client.py`, `src/syno/config.py`, `src/syno/cli.py` | `_SECRET_TEXT_RE` misses JSON-quoted keys (`"_sid": "..."`) and `cookie`/`authorization`; `redact_text` omits URL-encoded secrets; `SynologyConfig` exposes `password`/`otp_code` in `repr()`. |
| `S-06` | Medium | Audit Invariant (`UNKNOWN -> PASS`) & HTML CSP | `src/syno/audit.py` | Empty `SYNO.DSM.Info` (`{}`) coerces missing version/thermal telemetry to `PASS`; `isinstance(temp, (int, float))` accepts booleans; HTML output lacks CSP `<meta>`. |
| `S-07` | Low | Snippet Security & Path Validation | `scripts/snippets/powershell.ps1`, `scripts/snippets/curl.sh` | `powershell.ps1` does not preserve `SystemDefault` TLS or reject URL credentials, and `Confirm-SynoSharePath` breaks on valid `..` filenames while allowing `%2e%2e`/`\`; `curl.sh` allows `http://`. |
| `S-08` | Low | Retry Idempotency | `src/syno/client.py` | `_raw_request` retries `TimeoutError` and `429` even on mutating `POST` calls (`allow_writes=True`), risking duplicate non-idempotent writes. |

---

## 3. Detailed Findings

### `S-01` — MCP `confirm_write` Coerces `"false"` to `True` & Unchecked `int()` Crashes Server
- **Severity:** High
- **Category:** MCP Input Validation / Write-Gate Bypass
- **Location:** `src/syno/mcp_server.py:74-109`
- **Details:** `_handle_tool_call` performs zero type validation against `TOOLS[*]["inputSchema"]`:
  1. Line 88 uses `confirm_write = bool(arguments.get("confirm_write", False))`. Any non-empty string such as `"false"`, `"0"`, or `"no"` evaluates to `True` in Python, bypassing the `confirm_write=true` half of the MCP dual-lock whenever `SYNO_MCP_ALLOW_WRITES=1` is active (same `bool(...)` coercion affects `official_only` and `detail` on lines 79-80).
  2. Line 81 executes `limit=int(arguments.get("limit", 15))` outside any `try/except`, and line 99 executes `int(version)` inside `except (SynologyError, ValueError)` without catching `TypeError`. Supplying `limit: "abc"`, `limit: null`, `version: []`, or `version: true` raises an unhandled `ValueError` or `TypeError` that terminates `serve_stdio` (`src/syno/mcp_server.py:173`).
- **Remediation:** Enforce strict type checking (`isinstance(val, bool)`, `isinstance(val, int) and not isinstance(val, bool)`, `isinstance(val, dict)`) and reject unexpected keys (`additionalProperties: False` in schema is currently unenforced at runtime). Catch `(ValueError, TypeError)` in `_handle_tool_call` and return structured JSON-RPC/tool errors.

### `S-02` — Plaintext `http://` Permitted Without Opt-In & `urlopen()` Follows 3xx Redirects
- **Severity:** High
- **Category:** Transport Security / Credential Leakage / SSRF
- **Location:** `src/syno/config.py:45-57,151-163`, `src/syno/client.py:147-162,196-207`
- **Details:**
  1. `validate_base_url` (`src/syno/config.py:51`) permits `http://` for any hostname, and neither `load_config` nor `SynologyClient` checks `allow_insecure_local` or loopback before sending `account`, `passwd`, `otp_code`, `_sid`, and `X-SYNO-TOKEN` over plaintext HTTP.
  2. `_raw_request` (`src/syno/client.py:206`) calls default `urllib.request.urlopen()`, which enables `HTTPRedirectHandler` and environment proxies (`HTTP_PROXY`/`HTTPS_PROXY`). An HTTP 301/302/307/308 redirect from a NAS or reverse proxy is followed automatically, exposing `X-SYNO-TOKEN` and enabling SSRF to internal addresses.
- **Remediation:** Reject `http://` unless `allow_insecure_local=True` (and ideally loopback-only unless explicitly documented for trusted LAN), and replace `urlopen()` with `urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=self._ssl_ctx), _NoRedirectHandler())`.

### `S-03` — Arbitrary `cgi_path` Override & Case-Sensitive Reserved Parameter Filter
- **Severity:** High
- **Category:** Read-Only Allowlist Enforcement
- **Location:** `src/syno/client.py:129-135,319-334`, `src/syno/mcp_server.py:56,91,100`
- **Details:**
  1. `SynologyClient.call()` resolves `resolved_cgi = cgi_path or (entry.path if entry else "entry.cgi")` (`src/syno/client.py:320`). Even in read-only mode (and via MCP `syno_execute`), a caller can pair an allowlisted `(api, method)` such as `("SYNO.DSM.Info", "getinfo")` with any `.cgi` path (e.g., dedicated legacy CGI endpoints like `upload.cgi` or `FileStation/file_delete.cgi` that dispatch independently of the `api=` parameter).
  2. Parameter sanitization at `src/syno/client.py:330` checks `if k in ("api", "version", "method", "_sid"):`, which is case-sensitive and permits `"API"`, `"Method"`, `"Version"`, or `"_SID"` to pass into `req_params` alongside the validated keys.
- **Remediation:** When `entry` exists in `API_REGISTRY`, disallow overriding `cgi_path` in read-only mode (or reject mismatches against `entry.path`), disallow arbitrary `cgi_path` for unknown APIs unless writes are explicitly dual-locked, and filter reserved parameters using `k.strip().lower() in {"api", "version", "method", "_sid"}`.

### `S-04` — Unclosed `HTTPError` Responses Leak `<ssl.SSLSocket>` File Descriptors
- **Severity:** Medium
- **Category:** Resource Management / Mock Reliability
- **Location:** `src/syno/client.py:215-228`, `src/syno/mock_server.py:707`
- **Details:** In `SynologyClient._raw_request` (`src/syno/client.py:215-228`), `except HTTPError as exc:` inspects `exc.code` and `exc.headers` and stores `last_err = exc`, but never calls `exc.close()`. Because `urllib.error.HTTPError` holds an open `HTTPResponse` (`exc.fp`) referencing the underlying TLS socket, every retried `429`/`502`/`503`/`504` leaks an unclosed `ssl.SSLSocket` until garbage collection. Running `uv run --offline python -B -X tracemalloc=10 -W default -m unittest tests/test_mock_simulation.py` reproduced **6** `ResourceWarning: unclosed <ssl.SSLSocket>` leaks in `test_self_test_covers_all_28_apis_and_7_scenarios` (from the `rate-limited` scenario HTTP `429` responses) allocated at `urllib/request.py:1405 -> http/client.py:1527`. Additionally, `mock_server.py:707` wraps the listening socket directly (`ctx.wrap_socket(server.socket, server_side=True)`), causing TLS handshakes to run synchronously on the `serve_forever` accept thread.
- **Remediation:** Wrap `except HTTPError as exc:` handling in `try: ... finally: exc.close()`, clear `last_err` after formatting the safe error string, and in `mock_server.py` wrap client sockets inside `get_request`/`finish_request` (closing on `ssl.SSLError`).

### `S-05` — Secret Redaction Gaps & Plaintext Credential Fields in `SynologyConfig`
- **Severity:** Medium
- **Category:** Secret Hygiene
- **Location:** `src/syno/client.py:44-47,92-98,197,334`, `src/syno/config.py:91-107`, `src/syno/cli.py:67-69,119-121,158-160,182-184`
- **Details:**
  1. `_SECRET_TEXT_RE` (`src/syno/client.py:45`) only matches unquoted `key=val` / `key: val` and misses JSON-quoted keys (`"_sid": "secret"`), as well as `cookie`, `set-cookie`, `authorization`, and `did` (which are present in `_SECRET_KEYS` at `src/syno/client.py:37-40`).
  2. `redact_text` (`src/syno/client.py:92-98`) skips secrets shorter than 4 characters and omits `urllib.parse.quote` / `quote_plus` / JSON-escaped forms of `extra_secrets`, so URL-encoded password characters in a `URLError` are not scrubbed.
  3. `SynologyConfig` (`src/syno/config.py:91-104`) does not mark `password` or `otp_code` with `field(repr=False)`, exposing credentials if `repr(cfg)` is logged or captured in a traceback.
  4. `_raw_request` (`src/syno/client.py:197,334`) passes `_sid` in the URL query string on `GET` calls (`?api=...&_sid=...`), recording session IDs in NAS web/proxy access logs.
- **Remediation:** Add `field(default="", repr=False)` on `password` and `otp_code` in `SynologyConfig`, expand `_SECRET_TEXT_RE` and `redact_text` to match quoted keys and URL-encoded/JSON-escaped secret variants, and pass `_sid` via `Cookie: id=<_sid>` or POST form body where supported by DSM 7.x.

### `S-06` — `audit.py` Coerces Empty `SYNO.DSM.Info` to `PASS` & Omits HTML CSP Header
- **Severity:** Medium
- **Category:** Audit Invariant (`UNKNOWN != HEALTHY`) / XSS Defense-in-Depth
- **Location:** `src/syno/audit.py:45-57,179-221`
- **Details:**
  1. In `run_audit` (`src/syno/audit.py:45-57`), if `SYNO.DSM.Info.getinfo` returns `{}` (missing `version_string`, `version`, `temperature`, and `temperature_warn`), line 57 falls into the `else` branch and emits **`PASS`** (`DSM unknown; temp=n/aC`), violating the invariant that missing telemetry must record `UNKNOWN`. Line 54 (`isinstance(temp, (int, float))`) also accepts Python `bool` values (`True == 1`).
  2. `render_audit_html` (`src/syno/audit.py:179-221`) properly HTML-escapes all interpolated fields, but omits a restrictive `<meta http-equiv="Content-Security-Policy">` header (present in `titanhold-unifi`).
- **Remediation:** Return `UNKNOWN` in `dsm-info` when neither version nor thermal fields are present, reject `isinstance(temp, bool)`, and add `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none';">` to `render_audit_html`.

### `S-07` — Snippet TLS, Redirect, and Path-Check Weaknesses
- **Severity:** Low
- **Category:** Snippet Safety & Compatibility
- **Location:** `scripts/snippets/powershell.ps1:9-56`, `scripts/snippets/curl.sh:6-28`
- **Details:**
  1. `Test-SynoApiInfo` (`scripts/snippets/powershell.ps1:9-34`) lacks PS 5.1 `SecurityProtocol` fallback (for hosts not defaulting to `SystemDefault`) and allows `UserInfo`, queries, or fragments in `$BaseUrl`.
  2. `Confirm-SynoSharePath` (`scripts/snippets/powershell.ps1:49`) uses `$Path -match '\.\.'`, rejecting valid filenames containing `..` (e.g., `/backups/report..2026.tar`), while failing to reject `%2e%2e`, `%2f`, `\`, `?`, `#`, or `\x00`.
  3. `scripts/snippets/curl.sh:8-13` permits plaintext `http://` URLs without warning/opt-in, and `--fail-with-body` (`curl.sh:23,26`) requires curl `>= 7.76.0`.
- **Remediation:** Validate share path segments individually (plus `%2e`/`%2f`/`\`/`?`/`#`/control chars) in `powershell.ps1`, reject URL credentials/queries/fragments, and guard `http://` in `curl.sh`.

### `S-08` — Non-Idempotent `POST` Calls Retried on `TimeoutError` and `429`
- **Severity:** Low
- **Category:** Reliability / Side-Effect Safety
- **Location:** `src/syno/client.py:217-233`
- **Details:** `_raw_request` retries HTTP `429`/`502`/`503`/`504` (`src/syno/client.py:217`) and `TimeoutError` (`src/syno/client.py:230`) up to `max_retries=2` regardless of whether the call is an allowlisted read-only query or a mutating action (`allow_writes=True` + `confirm_write=True`). Retrying a `TimeoutError` on a mutating call (e.g., `SYNO.FileStation.CreateFolder`, `SYNO.Core.User.create`, `SYNO.Core.TaskScheduler.run`) can double-execute side effects.
- **Remediation:** Pass `is_read_only` into `_raw_request` and skip automatic retries (especially on `TimeoutError` and `502`/`503`/`504`) for non-read-only calls.

---

## 4. Repo-Specific Invariant Audit (`titanhold-synology`)

| Invariant | Status | Verification Evidence |
| :--- | :--- | :--- |
| **`(api, method)` Read-Only Allowlist & Bypass Resistance** | **Partial (`S-03`)** | `src/syno/catalog.py:382-406` accurately builds `_READ_ONLY_ALLOWLIST` excluding `SYNO.API.Auth`. `SynologyClient.call()` blocks unknown or mutating `(api, method)` pairs, but `S-03` (`cgi_path` override and case-sensitive param filtering) must be closed. |
| **MCP Dual-Lock & Zero CWD `.env` Auto-Load** | **Partial (`S-01`)** | `scripts/syno_mcp_server.py` -> `cmd_mcp` (`src/syno/cli.py:193`) passes `auto_load_cwd_env=False`, and `src/syno/config.py:159-168` reads `SYNO_MCP_ALLOW_WRITES` / `SYNO_ALLOW_INSECURE_LOCAL` solely from process `env`. However, `S-01` (`confirm_write="false"` coerced by `bool()`, unguarded `int()`) weakens MCP hardening. |
| **Secret / Session Redaction** | **Partial (`S-05`)** | `redact_data` scrubs dict keys (`passwd`, `password`, `otp_code`, `_sid`, `sid`, `synotoken`, `x-syno-token`, `cookie`, `set-cookie`, `authorization`, `did`), and `mock_server.py:231` redacts write logs, but `S-05` identifies regex/URL-encoding/`repr()` gaps. |
| **TLS Default & URL / SSRF Validation** | **Partial (`S-02`)** | `SynologyClient._build_ssl_context` enables default system CA verification unless `allow_insecure_local=True` (`--insecure-local`), and rejects unpinned self-signed certs in tests. However, `S-02` allows `http://` without opt-in and permits `urlopen()` redirects. |
| **BusyBox `ash` POSIX `sh` Compliance** | **Pass** | All 5 `scripts/dsm/*/*.sh`, `scripts/_templates/template.sh`, and `scripts/snippets/{curl.sh,ssh_diagnostics.sh}` use `#!/bin/sh`, `set -eu`, `[ ... ]`, `case`, `command -v`, and `printf` with zero Bashisms (`[[ ]]`, arrays, `pipefail`, `source`, `local`). (`shellcheck` is absent in this container; enforced in CI.) |
| **PS 5.1 / 7 Snippet Compatibility** | **Pass (with `S-07`)** | `scripts/snippets/powershell.ps1` uses `Set-StrictMode -Version Latest` and PS 5.1-compatible syntax (`PSScriptAnalyzerSettings.psd1` targets `@('5.1', '7.4')`); `S-07` notes URL/path validation improvements. |
| **`UNKNOWN` Never Coerced to `HEALTHY`** | **Partial (`S-06`)** | `scripts/dsm/*.sh` emit `UNKNOWN:` on missing `docker`/`smartctl`/`ss`/`synopkg` or unreadable logs; `src/syno/audit.py` preserves `UNKNOWN` on `105` permission-denied and missing arrays/booleans, except `dsm-info` on empty `{}` (`S-06`). |
| **AI ↔ Human Parity Matrix** | **Pass** | `knowledge/parity-matrix.md` maps `syno_search`, `syno_execute`, and all 5 skills (`syno-webapi`, `syno-storage-backup`, `syno-apps-containers`, `syno-ssh-tasks`, `syno-web-ui`) to matching scripts and docs; enforced by `tests/test_repo_structure.py`. |
| **Mock Simulator & Test Suite Quality** | **Pass (with `S-04`)** | All 15 tests in `tests/` (`test_client.py`, `test_audit_and_cli.py`, `test_catalog_and_mcp.py`, `test_mock_lab_e2e.py`, `test_mock_simulation.py`, `test_repo_structure.py`), `validate_repo.py`, and `build_catalog.py --check` passed; `mock_server.py` covers all 28 curated `SYNO.*` APIs and 7 scenarios over ephemeral real TLS, with `S-04` socket leaks to fix. |
| **Git SHA-256 Handling** | **Pass** | Zero 40-char SHA-1 commit regexes; `AGENTS.md:17` and `.github/workflows/ci.yml` (`checkout` `v7.0.1`) handle 64-char SHA-256 IDs cleanly. |

---

## 5. Strengths & Verified-Clean Areas

- **`.env` Privilege Isolation:** `src/syno/config.py:12-22,66-88,158-168` strictly allowlists only the 7 connection keys (`SYNO_URL`, `SYNO_USERNAME`, `SYNO_PASSWORD`, `SYNO_OTP_CODE`, `SYNO_SESSION`, `SYNO_CA_BUNDLE`, `SYNO_TIMEOUT`) from `.env` files without mutating `os.environ`, preventing an untrusted workspace `.env` from flipping `SYNO_MCP_ALLOW_WRITES` or `SYNO_ALLOW_INSECURE_LOCAL`.
- **Clean BusyBox `ash` Scripts:** All DSM shell scripts cleanly handle missing privileges or missing packages (`Container Manager`, `smartctl`, `synopkg`, `/etc/ssh/sshd_config`) by printing explicit `UNKNOWN:` status lines and avoiding fragile Bash extensions.
- **Comprehensive Real-TLS Simulator:** `src/syno/mock_server.py` tests OTP enforcement (`403`/`404`), least-privilege `105` error handling, `429 Retry-After` backoff, stateful mutations (`FileStation`, `Docker`, `DisasterRecovery.Snapshot`), and strict TLS rejection of unpinned self-signed certs.
- **Automated Repo Hygiene & Parity:** `tools/validate_repo.py` and `tests/test_repo_structure.py` enforce BOM-free UTF-8, LF endings, schema validity, `plugin.json` constraints, `SKILL.md` frontmatter, link integrity, and `docs/CATALOG.md` freshness.

---

## 6. Prioritized Remediation Roadmap

- **P0 (Required Before Enabling MCP or Production NAS Usage):**
  1. Fix `S-01` in `src/syno/mcp_server.py`: enforce strict `isinstance(..., bool)` for `confirm_write`/`official_only`/`detail`, strict integer/type validation for `limit`/`version`, reject unknown keys, and handle `TypeError`/`ValueError` gracefully.
  2. Fix `S-02` in `src/syno/config.py` and `src/syno/client.py`: require explicit `allow_insecure_local` (and loopback) for `http://`, install `_NoRedirectHandler`, and disable implicit env proxy inheritance unless opted in.
  3. Fix `S-03` in `src/syno/client.py`: lock `cgi_path` to `entry.path` when `api` is in the registry (and block arbitrary `cgi_path` in read-only mode), and normalize reserved parameter keys case-insensitively.
- **P1 (Next Maintenance Release):**
  1. Fix `S-04` in `src/syno/client.py:215-228` (`finally: exc.close()`) to eliminate all `ResourceWarning: unclosed <ssl.SSLSocket>` leaks, and wrap client sockets inside `get_request`/`finish_request` in `src/syno/mock_server.py`.
  2. Fix `S-05` (`repr=False` on `SynologyConfig` secrets, expanded `_SECRET_TEXT_RE` for JSON-quoted keys & `cookie`/`authorization`, URL-encoded redaction).
  3. Fix `S-06` (`dsm-info` `UNKNOWN` on empty `{}` and boolean guard; CSP header on HTML audit reports).
- **P2 (Backlog / Hardening):**
  1. Fix `S-07` (`powershell.ps1` `SystemDefault` TLS & path segment validation; `curl.sh` `http://` guard).
  2. Fix `S-08` (suppress automatic `TimeoutError`/`5xx` retries on mutating `POST` calls).
