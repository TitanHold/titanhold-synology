# Independent Security, Architecture, Correctness & Invariant Audit — `titanhold-synology`

## 1. Header Metadata

| Field | Value |
| :--- | :--- |
| **Model ID** | `gemini-4-neon-xhigh` |
| **Audit Date** | `2026-12-22` |
| **Repository** | `titanhold-synology` (`adpaolucci/titanhold-synology`) |
| **Audited Commit (`HEAD`, SHA-256)** | `0efef932648160a0ee15bd647977e6fce1434e5d20792c8861643b0fa49345a3` |
| **Executive Verdict** | **NO-GO** |
| **Overall Score** | **64 / 100** |

---

## 2. Executive Summary & Audit Scope

`titanhold-synology` is a zero-dependency Python 3.11+ toolkit, compact 2-tool stdio MCP server (`syno_search` + `syno_execute`), BusyBox `ash` DSM Task Scheduler script library, declarative blueprint set, and Antigravity plugin for Synology DSM 7.x NAS administration. Its architectural foundation is well-conceived: it centers read-only safety on an explicit `(api, method)` allowlist covering 28 curated `SYNO.*` namespaces (essential because DSM routes reads and writes through `/webapi/entry.cgi`), isolates `.env` loading to an explicit `SYNO_*` allowlist, keeps CWD `.env` auto-loading disabled in the MCP entrypoint, and ships a real-TLS loopback 7-scenario mock DSM simulator (`src/syno/mock_server.py`).

However, a fresh audit of current `HEAD` uncovered **12 empirically verified findings** (**1 Critical**, **4 High**, **5 Medium**, **2 Low**) that warrant a **NO-GO** verdict until remediated. Most critically:
1. **`S-01` (Critical)**: `src/syno/mcp_server.py:88` uses Python's `bool(arguments.get("confirm_write", False))` on the MCP `confirm_write` argument, so string values like `"false"`, `"0"`, or `"no"` evaluate to `True` and **bypass the second lock of the MCP dual-lock write guard**, allowing destructive calls (`SYNO.Core.System.reboot`, package stops, deletions) when `SYNO_MCP_ALLOW_WRITES=1` is set.
2. **`S-02`–`S-05` (High)**: `SynologyClient` follows arbitrary HTTP redirects via raw `urllib.request.urlopen` (leaking `_sid`, `X-SYNO-TOKEN`, and `passwd` cross-origin or over HTTPS-to-HTTP downgrades); `validate_base_url` allows cleartext `http://` remote URLs without opt-in and fails to reject embedded CRLF (`\r\n`); `call()` permits overriding `cgi_path` to an arbitrary `*.cgi` even while matching a read-only `(api, method)`; and multiple secret-redaction gaps exist (`SynologyConfig.__repr__` prints plaintext `password`/`otp_code`, `redact_text` omits `Cookie`/`Authorization` and URL-encoded forms, `redact_data` ignores `_known_secrets()`, and `call()` defaults to `GET` placing `_sid` in query strings).
3. **`S-06`–`S-09` (Medium)**: `src/syno/audit.py:56-57` violates the mandatory `UNKNOWN != HEALTHY` invariant by coercing an empty `SYNO.DSM.Info` response (`DSM unknown; temp=n/aC`) to `PASS`; `syno_search` crashes the entire MCP stdio server on non-integer `limit` or non-string `category`; `_raw_request` retries non-idempotent `POST` writes and logins; and `MockSynologyServer` leaks unclosed `ssl.SSLSocket` handles during `unittest` runs.

### Audit Scope

- **Core Python Package**: `src/syno/config.py`, `src/syno/catalog.py`, `src/syno/client.py`, `src/syno/mcp_server.py`, `src/syno/audit.py`, `src/syno/cli.py`, `src/syno/mock_server.py`.
- **CLI & MCP Entrypoints**: `scripts/syno*.py`, `mcp_config.example.json`.
- **DSM Shell & Cross-Platform Snippets**: `scripts/_templates/template.sh`, all 5 scripts under `scripts/dsm/`, `scripts/snippets/curl.sh`, `scripts/snippets/ssh_diagnostics.sh`, `scripts/snippets/powershell.ps1`.
- **Validation, Blueprints, Docs & CI**: `tools/validate_repo.py`, `tools/build_catalog.py`, `.github/workflows/ci.yml`, `plugin.json`, `rules/AGENTS.md`, `knowledge/parity-matrix.md`, `knowledge/auth-and-security.md`, `knowledge/mcp-architecture-design.md`, `blueprints/**/*.json`, and all 6 test modules under `tests/`.
- **Offline Verification Executed (Read-Only)**: `PYTHONDONTWRITEBYTECODE=1 uv run --offline python -m unittest discover -s tests -v` (21 tests passed, emitting `ResourceWarning: unclosed <ssl.SSLSocket>` in `test_mock_simulation.py`), `tools/validate_repo.py` (`VALIDATE_REPO_OK`), `sh -n` across all 8 `.sh` files, plus targeted read-only Python reproductions of `S-01`, `S-03`, `S-05`, `S-06`, and `S-07`.

---

## 3. Findings Summary Table

| ID | Severity | Category | File(s) | One-Line Summary |
| :--- | :--- | :--- | :--- | :--- |
| `S-01` | **Critical** | Security | `src/syno/mcp_server.py` | `bool(arguments.get("confirm_write", False))` treats `"false"` / `"0"` as `True`, bypassing the MCP dual-lock write guard. |
| `S-02` | **High** | Security | `src/syno/client.py` | Raw `urllib.request.urlopen` follows arbitrary HTTP redirects and inherits env proxies, risking cross-origin/downgrade leakage of `_sid`, `X-SYNO-TOKEN`, and `passwd`, plus SSRF. |
| `S-03` | **High** | Security | `src/syno/config.py`, `src/syno/client.py` | `validate_base_url` allows cleartext `http://` remote hosts without opt-in and returns raw strings containing embedded `\r\n` control characters. |
| `S-04` | **High** | Security | `src/syno/client.py`, `src/syno/mcp_server.py` | Read-only mode allows overriding `cgi_path` to an arbitrary `*.cgi` script while pairing it with a read-only `(api, method)`, bypassing registry path binding. |
| `S-05` | **High** | Security | `src/syno/config.py`, `src/syno/client.py` | Multiple secret redaction leaks: plaintext `SynologyConfig.__repr__`, missing `Cookie`/`Authorization` and URL-encoded redaction in `redact_text`, unredacted `_known_secrets()` in `redact_data`, and `_sid` sent in `GET` query strings by default. |
| `S-06` | **Medium** | Correctness / Invariant | `src/syno/audit.py` | Empty or incomplete `SYNO.DSM.Info` responses coerce missing version/thermal telemetry (`DSM unknown; temp=n/aC`) to `PASS`, violating the `UNKNOWN != HEALTHY` invariant. |
| `S-07` | **Medium** | Reliability / Security | `src/syno/mcp_server.py`, `src/syno/catalog.py` | Uncaught `ValueError`/`AttributeError` in `syno_search` crashes the MCP stdio server; `additionalProperties: false` is unenforced; `serve_stdio` lacks a max line-length cap. |
| `S-08` | **Medium** | Reliability | `src/syno/client.py` | `_raw_request` retries non-idempotent `POST` mutations and `SYNO.API.Auth.login` on `TimeoutError` and `502`/`503`/`504`, risking duplicate writes and triggering DSM Auto Block. |
| `S-09` | **Medium** | Reliability / Testing | `src/syno/mock_server.py`, `src/syno/cli.py` | Wrapping the listening socket directly in `ctx.wrap_socket` causes `ResourceWarning: unclosed <ssl.SSLSocket>` leaks and main-thread handshake blocking; malformed `id`/`Content-Length` raise uncaught `ValueError`; `--host` allows non-loopback binding. |
| `S-10` | **Medium** | Compatibility / Security | `scripts/snippets/powershell.ps1`, `scripts/snippets/curl.sh` | `powershell.ps1` omits PS 5.1 TLS 1.2 enablement, `UserInfo`/query checks, and `-MaximumRedirection 0`; `curl.sh` permits `http://` without opt-in and lacks `--max-time`. |
| `S-11` | **Low** | Correctness / UX | `scripts/dsm/diagnostics/get_storage_smart_summary.sh`, `scripts/dsm/backup/check_hyperbackup_status.sh`, `src/syno/config.py` | `/dev/sata[0-9]*` matches partition devices (`/dev/sata1p1`); `MAX_LINES=0` passes positive-integer check; explicit nonexistent `--env-file` silently returns `{}`. |
| `S-12` | **Low** | Tooling / Testing | `tools/validate_repo.py`, `tests/test_catalog_and_mcp.py`, `tests/test_client.py` | No regression test confirms `cmd_mcp` ignores CWD `.env`; `validate_repo.py` misses Synology secret patterns, `script_path` filename pairing, fenced-block skipping, and repo-root link bounds. |

---

## 4. Detailed Findings

### `S-01` — MCP Dual-Lock Write Guard Bypass via Python `bool()` Truthiness on `confirm_write`
- **Severity**: Critical | **Category**: Security
- **Location**: `src/syno/mcp_server.py:88` (`_handle_tool_call`), also lines `79-80`
- **Evidence**:
  Line 88 parses the second lock of the MCP dual-lock guard as:
  `confirm_write = bool(arguments.get("confirm_write", False))`
  In Python, `bool("false")`, `bool("0")`, and `bool("no")` all evaluate to `True`.
- **Attack / Failure Scenario**:
  Empirically reproduced against current `HEAD`: with `SynologyConfig(url="", allow_writes=True)` (representing `SYNO_MCP_ALLOW_WRITES=1`), calling `handle_jsonrpc_message` for `syno_execute` with `{"api": "SYNO.Core.System", "method": "reboot", "confirm_write": "false"}` completely bypassed `SynologyReadOnlyError` and reached `_raw_request` (`"SYNO_URL is not configured."`). Against a configured NAS, any MCP client or LLM that serializes `"confirm_write": "false"` (a common LLM tool-call type coercion mistake) triggers an unauthorized destructive mutation such as rebooting the NAS, deleting shares/files/snapshots, or stopping packages.
- **Remediation**:
  Strictly validate boolean types before use:
  ```python
  raw_confirm = arguments.get("confirm_write", False)
  if not isinstance(raw_confirm, bool):
      return _tool_result({"error": "confirm_write must be a boolean."}, is_error=True)
  confirm_write = raw_confirm
  ```
  Apply the same strict `isinstance(..., bool)` validation to `official_only` and `detail` in `syno_search` (lines 79-80) and add unit tests asserting `"false"`, `"1"`, and `1` are rejected for `confirm_write`.

### `S-02` — Unblocked HTTP Redirects and Env Proxy Inheritance Leak Session Tokens and Credentials
- **Severity**: High | **Category**: Security
- **Location**: `src/syno/client.py:19,204-206` (`SynologyClient._raw_request`)
- **Evidence**:
  Line 206 uses stdlib `urllib.request.urlopen(req, timeout=self.config.timeout, context=self._ssl_ctx)` directly rather than a custom `OpenerDirector` with a no-redirect handler and explicit proxy policy.
- **Attack / Failure Scenario**:
  `urlopen` installs `HTTPRedirectHandler` and `ProxyHandler()` (reading `HTTP_PROXY`/`HTTPS_PROXY` from the environment) by default. If a DSM reverse proxy, misconfigured virtual host, or on-path responder returns a `301`/`302`/`307`/`308` redirect:
  1. `urllib` follows the redirect automatically, forwarding `X-SYNO-TOKEN` headers and query-string `_sid` (or `POST` `passwd`/`otp_code` on `307`/`308`) to another origin or downgrading `https://` to plaintext `http://`.
  2. Redirects can target internal loopback or link-local metadata endpoints (`169.254.169.254`), enabling SSRF.
  3. Unintended process proxy variables can route local LAN NAS credentials through an upstream proxy.
- **Remediation**:
  Build an `opener = urllib.request.build_opener(ProxyHandler({}), HTTPSHandler(context=self._ssl_ctx), _NoRedirectHandler())` (with an explicit opt-in flag such as `SYNO_USE_ENV_PROXY=1` when proxies are genuinely required), rejecting all 3xx redirects with a structured `SynologyApiError`.

### `S-03` — Cleartext `http://` Allowed Without Opt-In and CRLF Accepted in `validate_base_url`
- **Severity**: High | **Category**: Security
- **Location**: `src/syno/config.py:45-57,151-163` (`validate_base_url`, `load_config`), `src/syno/client.py:148-161`
- **Evidence**:
  1. `validate_base_url` (line 51) accepts both `"https"` and `"http"` unconditionally (`if parsed.scheme not in ("https", "http"):`), and `load_config` / `SynologyClient` never check `parsed.scheme == "http"` against `allow_insecure_local` or `is_loopback_host`. Empirically confirmed: `load_config(env={"SYNO_URL": "http://198.51.100.10:5000"}, auto_load_cwd_env=False)` succeeds with `allow_insecure_local=False`.
  2. `validate_base_url` returns `cleaned` (the raw stripped input string) without checking for ASCII control characters (`\x00`–`\x1F`, `\x7F`). Because Python 3.12's `urlparse` strips `\r`/`\n`/`\t` during parsing, `validate_base_url("https://nas.local:5001/a\r\nb")` returns `'https://nas.local:5001/a\r\nb'` without raising (empirically confirmed).
- **Attack / Failure Scenario**:
  1. A typo (`http://nas.local:5000`) or an untrusted CWD `.env` setting `SYNO_URL=http://attacker.example:5000` (while `SYNO_USERNAME`/`SYNO_PASSWORD` exist in process env) transmits DSM credentials, OTP codes, and `_sid` in cleartext without requiring `--insecure-local` or `SYNO_ALLOW_INSECURE_LOCAL=1`, undermining `AGENTS.md` Invariant 3.
  2. Embedded `\r\n` or whitespace in `SYNO_URL` bypasses URL validation and causes downstream header/request errors or smuggling risks.
- **Remediation**:
  1. Reject any control characters (`ord(ch) < 32 or ord(ch) == 127`) and whitespace in `validate_base_url`, and validate `parsed.port` explicitly.
  2. Require `https://` by default in `validate_base_url` (`allow_http: bool = False`), permitting `http://` only when `allow_insecure_local=True` (and ideally warning or restricting to private/loopback addresses).

### `S-04` — Arbitrary `cgi_path` Override Bypasses Registry Path Binding in Read-Only Mode
- **Severity**: High | **Category**: Security
- **Location**: `src/syno/client.py:129-135,308-322` (`validate_cgi_path`, `SynologyClient.call`), `src/syno/mcp_server.py:91,100`
- **Evidence**:
  `SynologyClient.call` checks `is_read_only_call(safe_api, safe_method)` (line 311) and then resolves `resolved_cgi = cgi_path or (entry.path if entry else "entry.cgi")` (line 320). `syno_execute` forwards caller-supplied `cgi_path` directly to `client.call()` (line 100).
- **Attack / Failure Scenario**:
  In read-only mode (`allow_writes=False`), an MCP caller can pass a read-only pair `api="SYNO.DSM.Info"`, `method="getinfo"` together with `cgi_path="legacy_package/action.cgi"` and arbitrary `params`. `is_read_only_call` approves the request because `(api, method)` is allowlisted, ignoring that `cgi_path` points away from `entry.cgi` to a completely different CGI handler under `/webapi/` that may execute state-changing actions driven by `params` rather than `api`/`method`.
- **Remediation**:
  In read-only mode (`not (self.config.allow_writes and confirm_write)`), disallow overriding `cgi_path` to any value other than the registry entry's declared `entry.path` (or `entry.cgi` / `query.cgi` for entries using those paths). Even in write mode, restrict `cgi_path` against percent-encoded characters and verify single-segment or allowlisted subpaths.

### `S-05` — Secret & Session Redaction Gaps Across Config, Exceptions, Responses, and Default `GET` Transport
- **Severity**: High | **Category**: Security / Invariant Violation
- **Location**: `src/syno/config.py:91-104`, `src/syno/client.py:44-47,92-112,163-164,196-197,304,333-344`
- **Evidence**:
  Empirically verified against current `HEAD`:
  1. `SynologyConfig` (`config.py:91-104`) is a `@dataclass(frozen=True)` with no custom `__repr__` and no `repr=False` on `password` or `otp_code`: `repr(cfg)` outputs `password='SUPER_SECRET_PASSWORD', otp_code='654321'` in plaintext.
  2. `_SECRET_TEXT_RE` (`client.py:44-47`) matches `passwd`, `password`, `otp_code`, `_sid`, `sid`, `synotoken`, `x-syno-token`, but **omits `cookie`, `set-cookie`, `authorization`, and `did`** (violating `AGENTS.md` Invariant 2 which explicitly requires redacting `Cookie` headers). Confirmed: `redact_text("Cookie: id=MY_SID_TOKEN; Authorization: Bearer MY_BEARER_TOK")` returns the string completely unmodified.
  3. `redact_text` (`client.py:92-98`) replaces only exact raw `extra_secrets` substrings (skipping secrets `< 4` chars, not sorting longest-first, and not scrubbing `quote`/`quote_plus`/JSON-escaped variants). Confirmed: `redact_text("https://nas/entry.cgi?x=p%26w%3Dsecret", ("p&w=secret",))` leaks the URL-encoded secret.
  4. `redact_data` (`client.py:101-112,344`) does not pass `self._known_secrets()` to `redact_text`, so active tokens echoed inside non-secret-named fields (e.g., error detail strings or task stdout) pass through unredacted.
  5. `SynologyClient.call()` defaults to `http_method="GET"` (line 304) and places `_sid` in the URL query string (`client.py:196-197,334`), exposing live session IDs in DSM nginx/reverse-proxy access logs.
- **Remediation**:
  1. Mark `password` and `otp_code` with `field(default="", repr=False)` or implement a redacted `SynologyConfig.__repr__`.
  2. Add `cookie`, `set-cookie`, `authorization`, and `did` to `_SECRET_TEXT_RE`, and upgrade `redact_text` to match raw, `quote`, `quote_plus`, and JSON-escaped variants longest-first (matching `titanhold-unifi`'s `redact_secret`).
  3. Thread `extra_secrets=self._known_secrets()` through `redact_data()` on responses and MCP error payloads.
  4. Prefer `POST` form bodies or `Cookie: id=<sid>` header (instead of `GET` query string `_sid`) for authenticated DSM calls where supported.

### `S-06` — `UNKNOWN -> PASS` Coercion on Empty/Partial `SYNO.DSM.Info` in `audit.py`
- **Severity**: Medium | **Category**: Correctness / Invariant Violation
- **Location**: `src/syno/audit.py:45-58` (`run_audit`)
- **Evidence**:
  When `SYNO.DSM.Info.getinfo` returns a non-`None` dict with missing fields (e.g., `{}` or `{"version_string": None, "temperature": None, "temperature_warn": None}`), lines 49-57 set `ver = "unknown"` and fall into the `else` branch at line 56-57, emitting:
  `AuditCheck("dsm-info", "system", "DSM version & thermal info", "PASS", "DSM unknown; temp=n/aC")`.
  Empirically reproduced: passing `{}` for `SYNO.DSM.Info` returned `('dsm-info', 'PASS', 'DSM unknown; temp=n/aC')`. Additionally, line 54 (`isinstance(temp, (int, float))`) accepts `bool` (`True == 1`), classifying a malformed boolean `temperature: True` as `PASS`.
- **Attack / Failure Scenario**:
  A schema change, partial API response, or stripped least-privilege payload returning `{}` for `SYNO.DSM.Info` is falsely scored as `PASS` in the posture audit, violating `AGENTS.md` Invariant 5 (`UNKNOWN` must never be coerced to `PASS`/`HEALTHY`).
- **Remediation**:
  Require at least a non-empty version string AND valid numeric (non-bool, finite) `temperature` or boolean `temperature_warn` before returning `PASS`; emit `UNKNOWN` whenever required telemetry fields are absent or malformed. Also harden list comprehensions at lines 96, 111, 128, and 145 against non-dict list elements.

### `S-07` — Unhandled Exceptions Crash MCP Server + Missing Schema/Size Guards
- **Severity**: Medium | **Category**: Reliability / Security
- **Location**: `src/syno/mcp_server.py:74-109,150-178`, `src/syno/catalog.py:419-420`
- **Evidence**:
  1. `_handle_tool_call` wraps `syno_execute` in `try/except`, but **`syno_search` (lines 75-83) has no exception handling**. Empirically reproduced: sending `{"name": "syno_search", "arguments": {"limit": "abc"}}` raises an unhandled `ValueError` inside `serve_stdio`, terminating the MCP server process immediately. Passing `category: 123` similarly crashes on `category.strip()` (`catalog.py:419`) with `AttributeError`.
  2. Neither `syno_search` nor `syno_execute` rejects unknown keys despite declaring `"additionalProperties": False` in `TOOLS` (lines 40, 61) — passing unexpected arguments (including credential keys like `"password"` or `"_sid"`) is silently ignored rather than rejected.
  3. `serve_stdio` (line 156: `for raw_line in in_stream:`) places no upper bound on incoming line length, allowing a single oversized message to exhaust memory.
- **Remediation**:
  Wrap `handle_jsonrpc_message` dispatch in a guarded error boundary returning JSON-RPC `-32602`/`-32603` (redacted), validate argument types and reject unknown keys against explicit allowlists (rejecting any credential keys), and enforce a bounded line reader (e.g., 1 MB cap) in `serve_stdio`.

### `S-08` — Retries on Non-Idempotent `POST` Mutations and `login` Risk Duplicate Writes and Auto Block
- **Severity**: Medium | **Category**: Reliability / Security
- **Location**: `src/syno/client.py:203-237,255,336` (`_raw_request`, `login`, `call`)
- **Evidence**:
  `_raw_request` defaults to `max_retries=2` and retries on `429`, `502`, `503`, `504`, and `TimeoutError` regardless of whether the operation is read-only or mutating. Both `login()` (line 255) and mutating `call()` invocations (line 336, e.g., `SYNO.FileStation.CreateFolder`, `SYNO.Core.TaskScheduler.run`, `SYNO.DisasterRecovery.Snapshot.create`, `SYNO.Core.System.reboot`) use this default retry loop.
- **Attack / Failure Scenario**:
  1. A mutating `POST` that succeeds server-side just before a response `TimeoutError` or proxy `502`/`504` is re-executed up to 3 times, creating duplicate tasks/snapshots/folders or repeating destructive actions.
  2. A timed-out or rate-limited `login()` call retries authentication 3 times automatically, accelerating DSM Auto Block IP lockouts (error `407`) or invalidating single-use 2FA OTPs.
- **Remediation**:
  Pass `max_retries=0` for `login()` and all non-read-only calls (when `not is_read_only_call(safe_api, safe_method)`), retrying transient HTTP/timeout errors only for allowlisted read-only calls.

### `S-09` — Mock Simulator Socket Leaks (`ResourceWarning`), Handshake Blocking, and Unvalidated Binding/Inputs
- **Severity**: Medium | **Category**: Reliability / Testing
- **Location**: `src/syno/mock_server.py:411,696,704-720`, `src/syno/cli.py:204,217-227`
- **Evidence**:
  1. Running `uv run --offline python -m unittest discover -s tests -v` emitted 5 `ResourceWarning: unclosed <ssl.SSLSocket>` warnings during `test_mock_simulation.py`. Root cause: `MockSynologyServer.start()` (line 707) wraps the listening socket directly via `server.socket = ctx.wrap_socket(server.socket, server_side=True)`. TLS handshakes execute synchronously on the single accept thread, and rejected handshakes (such as `run_self_test` line 765 testing strict TLS rejection) leak unclosed `SSLSocket` instances.
  2. `mock_server.py:696` (`int(self.headers.get("Content-Length", "0") or "0")`) and `mock_server.py:411` (`int(params.get("id", "1") or "1")`) do not guard against malformed non-integer or negative values.
  3. `src/syno/cli.py:204,217` (`cmd_mock_server`) accepts arbitrary `--host` values (e.g., `0.0.0.0`) without restricting to loopback, while printing the mock password in plaintext to stdout (line 223).
- **Remediation**:
  Override `get_request` / `process_request_thread` in `_QuietTLSServer` to perform `ctx.wrap_socket` per accepted client socket inside a worker thread with guaranteed `try/except/close()` cleanup on `ssl.SSLError`, set `daemon_threads = True`, validate `Content-Length`/`id` integers safely, and restrict `--host` to loopback (`127.0.0.1`, `::1`, `localhost`).

### `S-10` — PowerShell 5.1 TLS 1.2 Omission and Snippet URL/Redirect Guard Gaps
- **Severity**: Medium | **Category**: Compatibility / Security
- **Location**: `scripts/snippets/powershell.ps1:9-34,49`, `scripts/snippets/curl.sh:7-28`
- **Evidence**:
  1. `scripts/snippets/powershell.ps1` does not configure `[Net.ServicePointManager]::SecurityProtocol` to include `Tls12` on Windows PowerShell 5.1 (when non-zero/non-`SystemDefault`), which causes TLS handshake failures against DSM 7.x endpoints enforcing TLS 1.2+. `Test-SynoApiInfo` also accepts `http://`, does not reject `UserInfo`/query/fragment in `$BaseUrl`, and omits `-MaximumRedirection 0`. `Confirm-SynoSharePath` (line 49) blocks any `..` substring (rejecting valid filenames like `/backups/v1..v2`) while allowing `%2e%2e`, `\`, and `\x00`.
  2. `scripts/snippets/curl.sh` allows `http://` without opt-in and passes neither `--max-time` nor `--proto '=https'` (curl hangs indefinitely if a NAS stalls).
- **Remediation**:
  Add `SystemDefault`-preserving TLS 1.2/1.3 activation, `https://`-default + `UserInfo`/query/fragment rejection, and `-MaximumRedirection 0` to `powershell.ps1`; enforce segment-level `..` + `%2e`/`\`/`\x00` checks in `Confirm-SynoSharePath`; add `--max-time 30` and HTTPS-by-default check to `curl.sh`.

### `S-11` — BusyBox `ash` SMART Device Glob Matches Partitions & Silent Missing `--env-file`
- **Severity**: Low | **Category**: Correctness / UX
- **Location**: `scripts/dsm/diagnostics/get_storage_smart_summary.sh:19`, `scripts/dsm/backup/check_hyperbackup_status.sh:6-11`, `src/syno/config.py:68-70,139-140`
- **Evidence**:
  1. `get_storage_smart_summary.sh:19` iterates `for dev in /dev/sata[0-9]* /dev/sd[a-z] /dev/nvme[0-9]n[0-9]; do`. On DSM 7.x, `/dev/sata[0-9]*` matches partition nodes (`/dev/sata1p1`, `/dev/sata1p2`, `/dev/sata1p5`) in addition to whole-disk nodes (`/dev/sata1`), causing redundant `smartctl -H` calls per partition, while `/dev/nvme[0-9]n[0-9]` misses multi-digit NVMe indices and `/dev/sas*` rackstation bays.
  2. `check_hyperbackup_status.sh:6-11` rejects non-digits but accepts `MAX_LINES=0` despite printing `"MAX_LINES must be a positive integer."`.
  3. `src/syno/config.py:68-70,139-140` silently returns `{}` when an operator explicitly supplies a nonexistent `--env-file` path instead of raising an error (masking path typos; tests should use a dedicated `--no-env-file` flag instead of `--env-file /nonexistent`).
- **Remediation**:
  Filter partition nodes out of the `/dev/sata*` loop (e.g., `case "$dev" in *p[0-9]*) continue ;; esac`), reject `MAX_LINES -eq 0`, and raise `FileNotFoundError` / `ValueError` when an explicitly passed `--env-file` does not exist (adding `--no-env-file` for test isolation).

### `S-12` — Missing MCP Zero-CWD-`.env` Regression Test & Validator Gaps
- **Severity**: Low | **Category**: Tooling / Testing
- **Location**: `tests/test_catalog_and_mcp.py`, `tests/test_client.py`, `tools/validate_repo.py:44-51,171-174,225-235`
- **Evidence**:
  1. No test in `tests/` verifies that `scripts/syno_mcp_server.py` / `cmd_mcp` refuses to auto-load a `.env` file present in CWD (a mandatory safety invariant in `AGENTS.md`).
  2. `tools/validate_repo.py` checks only 4 generic secret regexes (no `SYNO_PASSWORD=`, `_sid=`, `SynoToken=`, `.dss`, or `.pem` checks), does not assert that `script_path` in `.meta.json` matches the companion `.sh` stem, and its Markdown link scanner (lines 51, 225-235) neither strips fenced code blocks nor validates that resolved links remain inside the repository root.
- **Remediation**:
  Add a subprocess/unit test placing a poisoned `.env` in a temporary CWD and verifying `cmd_mcp` ignores it; expand `tools/validate_repo.py` secret patterns, companion-path assertions, fenced-block stripping, and repo-root link containment checks.

---

## 5. Repo-Specific Invariant Audit (`titanhold-synology`)

| Invariant | Status | Verified Details |
| :--- | :--- | :--- |
| **`(api, method)` Read-Only Allowlist & Bypass Resistance** | **PARTIAL** | Core `_READ_ONLY_ALLOWLIST` in `src/syno/catalog.py:382-387` properly excludes `SYNO.API.Auth` and defaults unknown `(api, method)` pairs to blocked. However, **arbitrary `cgi_path` overrides in `client.py:320` / `mcp_server.py:100` bypass registry path binding in read-only mode (`S-04`)**. |
| **MCP Dual-Lock (`SYNO_MCP_ALLOW_WRITES=1` + `confirm_write=true`) & Zero CWD `.env` Auto-Load** | **FAIL** | `cmd_mcp` properly sets `auto_load_cwd_env=False` (`cli.py:193`), and `.env` parsing strictly excludes `SYNO_MCP_ALLOW_WRITES` (`config.py:12-22`). However, **`confirm_write = bool(...)` in `mcp_server.py:88` allows `"false"` / `"0"` to bypass the second lock (`S-01`)**, and there is no regression test guarding zero CWD `.env` auto-load (`S-12`). |
| **Secret / Session Redaction (`_sid`, `SynoToken`, `Cookie`, `passwd`, `otp_code`)** | **FAIL** | Multiple leaks verified (`S-05`): `SynologyConfig.__repr__` prints plaintext `password`/`otp_code`; `_SECRET_TEXT_RE` omits `Cookie`/`Set-Cookie`/`Authorization`/`did`; URL-encoded secrets bypass `redact_text`; `redact_data` ignores `_known_secrets()`; default `GET` transmits `_sid` in query strings. |
| **TLS Default & URL / SSRF Validation** | **FAIL** | Default `ssl.create_default_context()` verifies HTTPS certs when `https://` is used, and `ca_bundle` works. However, **`validate_base_url` allows cleartext `http://` remote URLs without opt-in and permits CRLF (`S-03`)**, and **`_raw_request` follows HTTP redirects + env proxies (`S-02`)**. |
| **BusyBox `ash` POSIX `sh` Compliance** | **PASS** | All 8 shell scripts (`scripts/_templates/template.sh`, 5 `scripts/dsm/*/*.sh`, `scripts/snippets/curl.sh`, `scripts/snippets/ssh_diagnostics.sh`) pass `sh -n` and avoid Bashisms (`[[`, arrays, `pipefail`, `source`, `local`). Minor operational bugs in `get_storage_smart_summary.sh` and `check_hyperbackup_status.sh` (`S-11`). |
| **PS 5.1 / 7 Snippet Compatibility** | **PARTIAL** | `scripts/snippets/powershell.ps1` uses zero PS7-only syntax and passes `PSScriptAnalyzer` in CI, but omits PS 5.1 TLS 1.2 enablement, `UserInfo`/query checks, and `-MaximumRedirection 0` (`S-10`). |
| **`UNKNOWN` Never Coerced to `HEALTHY`** | **FAIL** | Most checks in `src/syno/audit.py` preserve `UNKNOWN` well (including permission-denied error `105`), **except `dsm-info` (`audit.py:45-57`), which coerces empty/missing DSM version and thermal data to `PASS` (`S-06`)**. |
| **AI-Human Parity Matrix** | **PASS** | `knowledge/parity-matrix.md` covers both MCP tools (`syno_search`, `syno_execute`) and all 5 skills (`syno-webapi`, `syno-storage-backup`, `syno-apps-containers`, `syno-ssh-tasks`, `syno-web-ui`), verified by `tests/test_repo_structure.py:21-27`. |
| **Mock Simulator / Socket Lifecycle & Test Suite Quality** | **PARTIAL** | Rich 28-API / 7-scenario real-TLS simulator and 21 passing tests, but **5 `ResourceWarning: unclosed <ssl.SSLSocket>` leaks occur during test execution** due to wrapping the listening socket directly (`S-09`), and tests miss `confirm_write` type confusion, redirect blocking, and CWD `.env` isolation in MCP. |

---

## 6. Strengths & Verified-Clean Areas

- **Sound `(api, method)` Architecture**: Explicitly recognizes DSM's `/webapi/entry.cgi` design rather than relying on HTTP verb filtering, cataloging 28 curated `SYNO.*` APIs with separate `read_methods` and `write_methods` tuples and excluding `SYNO.API.Auth` from generic execute.
- **Clean `.env` Key Isolation**: `load_env_file` (`src/syno/config.py:66-88`) does not mutate `os.environ`, handles UTF-8 BOM via `utf-8-sig`, and strictly excludes security override flags (`SYNO_MCP_ALLOW_WRITES`, `SYNO_ALLOW_INSECURE_LOCAL`).
- **Clean BusyBox `ash` Scripts & Escaped HTML Reports**: All 5 `scripts/dsm/*/*.sh` scripts and both POSIX shell snippets are minimal, read-only, exit explicitly, and avoid Bashisms; `render_audit_html` (`src/syno/audit.py:179-221`) escapes all untrusted strings with `html.escape`.
- **Strong CI Pipeline Hygiene**: `.github/workflows/ci.yml` pins GitHub Actions by commit SHA, sets `persist-credentials: false`, `concurrency:`, and `timeout-minutes: 15`, verifies Windows `cp1252` MCP stdio resilience, runs `shellcheck -s sh`, and runs `PSScriptAnalyzer` on `powershell.ps1`.
- **Git SHA-256 Cleanliness**: Zero hardcoded 40-char SHA-1 assumptions; `actions/checkout` v7 configured properly.

---

## 7. Prioritized Remediation Roadmap

### `P0` — Blockers (Must Fix Before Any Production / MCP Use)
1. **Fix MCP `confirm_write` boolean type confusion (`S-01`)** in `src/syno/mcp_server.py:88` (require `isinstance(raw, bool)`).
2. **Disable HTTP redirects and default env proxies in `SynologyClient._raw_request` (`S-02`)** via a custom `OpenerDirector` (`ProxyHandler({})` + `_NoRedirectHandler`).
3. **Enforce HTTPS-by-default and reject control chars/CRLF in `validate_base_url` (`S-03`)** (`src/syno/config.py:45-57`).
4. **Lock `cgi_path` to registry paths in read-only mode (`S-04`)** (`src/syno/client.py:311-320`).
5. **Close all 5 secret-redaction gaps (`S-05`)**: redact `SynologyConfig.__repr__`, add `Cookie`/`Set-Cookie`/`Authorization`/`did` + URL/JSON-escaped secret scrubbing to `redact_text`, pass `_known_secrets()` to `redact_data`, and avoid `GET` query-string `_sid` by default.

### `P1` — High-Priority Hardening & Invariant Fixes
6. **Fix `UNKNOWN -> PASS` coercion in `src/syno/audit.py:45-58` (`S-06`)** and reject boolean `temperature` values.
7. **Harden `src/syno/mcp_server.py` (`S-07`)**: catch `ValueError`/`TypeError` on `syno_search`, enforce `additionalProperties: false` (rejecting unknown/secret args), and cap stdin line size.
8. **Stop retrying non-idempotent `POST` writes and `login` (`S-08`)** in `src/syno/client.py:203-237,255`.
9. **Fix `MockSynologyServer` per-connection TLS wrapping (`S-09`)** to eliminate `ResourceWarning` socket leaks and accept-thread blocking; restrict `--host` to loopback.
10. **Harden `scripts/snippets/powershell.ps1` and `scripts/snippets/curl.sh` (`S-10`)**: add PS 5.1 TLS 1.2 activation, `-MaximumRedirection 0`, HTTPS-default URL validation, and `--max-time`.

### `P2` — Operational Polish & Test/Validator Depth
11. **Fix `get_storage_smart_summary.sh` partition glob, `check_hyperbackup_status.sh` `MAX_LINES=0`, and missing `--env-file` erroring (`S-11`)**.
12. **Add MCP zero-CWD-`.env` test and expand `tools/validate_repo.py` (`S-12`)** (Synology secret patterns, `script_path` stem matching, fenced-block skipping, and repo-root link bounds).
