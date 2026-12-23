# Security, Architecture & Invariant Audit — `titanhold-synology`

## 1. Header Metadata

| Field | Value |
| :--- | :--- |
| **Model ID** | `gemini-helium-xhigh` |
| **Audit Date** | `2026-12-22` |
| **Repository** | `titanhold-synology` (`adpaolucci/titanhold-synology`) |
| **Commit (`HEAD`, SHA-256)** | `0efef932648160a0ee15bd647977e6fce1434e5d20792c8861643b0fa49345a3` |
| **Executive Verdict** | **NO-GO** *(for production / write-enabled MCP or untrusted networks; loopback read-only testing usable)* |
| **Overall Score** | **66 / 100** |

> Independent read-only audit conducted directly from source at `HEAD`. `shellcheck` and `pwsh`/`powershell.exe` were unavailable on this Linux host; DSM `ash` and PowerShell files were audited statically alongside read-only Python validation and real-TLS loopback unit/E2E tests.

## 2. Executive Summary & Audit Scope

`titanhold-synology` provides a clean zero-dependency Python client (`src/syno`), a 2-tool stdio JSON-RPC 2.0 MCP server (`syno_search`, `syno_execute`), a read-only posture auditor, a 28-API real-TLS loopback simulator covering 7 scenarios, BusyBox `ash` DSM scripts, PowerShell/curl snippets, declarative blueprints, skills, and a parity matrix.

Baseline checks executed read-only with `PYTHONDONTWRITEBYTECODE=1`:
- `uv run --offline python tools/validate_repo.py` — **PASS** (`VALIDATE_REPO_OK`)
- `uv run --offline python -m unittest discover -s tests -v` — **PASS** (`Ran 21 tests in 9.067s`), *with multiple `ResourceWarning: unclosed <ssl.SSLSocket ...>` warnings emitted during `test_mock_simulation.py`.*

Scope inspected:
- Core Python package: `src/syno/config.py`, `src/syno/catalog.py`, `src/syno/client.py`, `src/syno/mcp_server.py`, `src/syno/audit.py`, `src/syno/cli.py`, `src/syno/mock_server.py`, `scripts/syno_mcp_server.py`.
- Shell & PowerShell scripts: all `scripts/dsm/*/*.sh`, `scripts/_templates/template.sh`, `scripts/snippets/curl.sh`, `scripts/snippets/ssh_diagnostics.sh`, `scripts/snippets/powershell.ps1`.
- Tooling, tests, CI & governance: `tools/validate_repo.py`, `tests/test_client.py`, `tests/test_catalog_and_mcp.py`, `tests/test_audit_and_cli.py`, `tests/test_mock_lab_e2e.py`, `tests/test_mock_simulation.py`, `.github/workflows/ci.yml`, `.env.example`, `mcp_config.example.json`, `plugin.json`, `rules/AGENTS.md`, `knowledge/parity-matrix.md`, `blueprints/containers/hardened-compose-template.json`.

Despite strong architectural fundamentals (exact `(api, method)` read-only allowlist excluding `SYNO.API.Auth`, zero CWD `.env` auto-load in MCP, escaped HTML audit output, and real-TLS loopback simulation), **two High-severity security flaws** block production readiness: a Python truthiness bypass (`bool("false") == True`) on the MCP dual-lock write guard (`S-01`), and automatic HTTP redirect following in `urllib.request.urlopen` enabling cross-origin token/credential leakage, HTTPS→HTTP downgrade, and SSRF (`S-02`). Additional Medium findings affect plaintext `http://` acceptance and non-local `--insecure-local` (`S-03`), MCP pre-policy login and crash/DoS vectors (`S-04`), an `UNKNOWN -> PASS` coercion defect in `audit.py` (`S-05`), incomplete secret redaction (`S-06`), and unpinned `cgi_path` overrides (`S-07`).

## 3. Findings Summary Table

| ID | Severity | Category | File(s) | Summary |
| :--- | :--- | :--- | :--- | :--- |
| `S-01` | High | Security / AuthZ Dual-Lock Bypass | `src/syno/mcp_server.py` | `bool(arguments.get("confirm_write", False))` turns string `"false"`/`"0"` into `True`, unlocking MCP writes when `SYNO_MCP_ALLOW_WRITES=1`. |
| `S-02` | High | Security / Redirect SSRF & Credential Leak | `src/syno/client.py` | `urllib.request.urlopen` follows 3xx redirects by default, risking HTTPS→HTTP downgrade, cross-host `X-SYNO-TOKEN`/`_sid`/`passwd`/`otp_code` leak, and SSRF. |
| `S-03` | Medium | Security / Transport & TLS Scope | `src/syno/config.py`, `src/syno/client.py` | `validate_base_url` allows plaintext `http://` to any remote host without opt-in; `--insecure-local` disables TLS verification for public hosts. |
| `S-04` | Medium | Security / Policy Ordering & MCP Robustness | `src/syno/mcp_server.py`, `src/syno/catalog.py` | `syno_execute` logs in (consuming TOTP / risking Auto Block) *before* checking the read-only guard; unguarded `int(limit)` / `category.strip()` crash MCP; unbounded stdin line size. |
| `S-05` | Medium | Correctness / Invariant Violation | `src/syno/audit.py` | Empty or incomplete `SYNO.DSM.Info` payloads are coerced to `PASS` (`"DSM unknown; temp=n/aC"`), violating `UNKNOWN != HEALTHY`. |
| `S-06` | Medium | Security / Secret Redaction | `src/syno/client.py`, `src/syno/mcp_server.py` | `redact_text` omits `Cookie`/`Set-Cookie`/`Authorization`/`did`, misses URL/JSON-escaped forms, and does not sort longest-first; `_tool_result` omits config secrets; GET sends `_sid` in URL query. |
| `S-07` | Medium | Security / Allowlist Binding | `src/syno/client.py`, `src/syno/mcp_server.py` | `cgi_path` override permits targeting arbitrary `*.cgi` scripts under `/webapi/` instead of binding allowlisted `(api, method)` calls to their cataloged CGI path. |
| `S-08` | Low | Reliability / Leaks & Error Handling | `src/syno/client.py`, `src/syno/mock_server.py` | `HTTPError` not closed; `HTTPException`/`OSError` uncaught in client and MCP; non-dict `error` crashes parser; listening-socket TLS wrap causes blocking handshakes and `ResourceWarning` socket leaks. |
| `S-09` | Low | Security & Compat / Snippets | `scripts/snippets/powershell.ps1`, `scripts/snippets/curl.sh` | PS snippet lacks TLS 1.2 guard for PS 5.1, lacks `-MaximumRedirection 0`, allows `http://`, and misses `%2e%2e`/`\`/control chars; `curl.sh` uses `--fail-with-body` (curl >= 7.76) and permits `http://`. |
| `S-10` | Low | Correctness / DSM `ash` Scripts | `scripts/dsm/diagnostics/get_storage_smart_summary.sh`, `scripts/dsm/backup/check_hyperbackup_status.sh`, `scripts/dsm/containers/get_container_status.sh` | `/dev/sata[0-9]*` matches partition nodes (spurious `smartctl` failures); `MAX_LINES=0` accepted; container script header promises restart counts omitted in format string. |
| `S-11` | Low | Governance / Validator Gaps | `tools/validate_repo.py` | Scans Markdown links in `audits/` and code blocks, fails on `file://`, lacks root-escape check, misses `script_path` stem check, checks only 4 secret patterns, and reads unbounded file sizes. |
| `S-12` | Info | Hygiene & Parity Notes | `src/syno/mock_server.py`, `src/syno/cli.py`, `src/syno/catalog.py` | Unvalidated `int()` in mock server; `inventory` table view omits `storage`; `mock-server --host` permits non-loopback while printing mock creds; `TaskScheduler.get_output` in read-only allowlist can expose script output secrets. |

## 4. Detailed Findings

### `S-01` — MCP Dual-Lock Write Guard Bypass via Python `bool()` Coercion (High)
- **Location**: `src/syno/mcp_server.py:88` (`_handle_tool_call`)
- **Detail**: `confirm_write = bool(arguments.get("confirm_write", False))` converts any truthy non-boolean JSON value into `True`.
- **Concrete Scenario**: When `SYNO_MCP_ALLOW_WRITES=1` is enabled on the MCP server, a tool caller or LLM passing `"confirm_write": "false"`, `"confirm_write": "0"`, or `"confirm_write": [0]` evaluates `bool(...)` as `True`, bypassing the per-call dual-lock confirmation and executing destructive DSM calls (e.g., `SYNO.FileStation.Delete.start`, `SYNO.Core.System.reboot`, `SYNO.Core.User.delete`).
- **Remediation**: Enforce strict boolean validation: `raw_confirm = arguments.get("confirm_write", False); if not isinstance(raw_confirm, bool): return _tool_result({"error": "confirm_write must be a boolean"}, is_error=True); confirm_write = raw_confirm` (and pass `confirm_write is True`). Add regression tests for `"false"`, `"0"`, `1`, and `[0]` in `tests/test_catalog_and_mcp.py`.

### `S-02` — Automatic HTTP Redirect Following Enables Token Leak, Downgrade & SSRF (High)
- **Location**: `src/syno/client.py:206` (`SynologyClient._raw_request`)
- **Detail**: `_raw_request` calls stdlib `urllib.request.urlopen(req, timeout=self.config.timeout, context=self._ssl_ctx)` directly, which installs the default `HTTPRedirectHandler` (following `301`/`302`/`303`/`307`/`308` redirects) and honors ambient `HTTP_PROXY`/`HTTPS_PROXY` environment variables.
- **Concrete Scenario**: If a compromised proxy, misconfigured DSM reverse proxy, or spoofed host responds with `302 Location: http://attacker.example/collect` (or `http://169.254.169.254/...`), `urllib` follows the redirect automatically — downgrading TLS to plaintext HTTP, forwarding custom header `X-SYNO-TOKEN` (and on `GET`, `_sid` in the URL query string), and potentially leaking `POST` credentials (`passwd`, `otp_code`) on `307`/`308` redirects.
- **Remediation**: Build an explicit `urllib.request.build_opener(...)` with a `_NoRedirectHandler` subclass that raises `urllib.error.HTTPError` instead of redirecting (plus opt-in `ProxyHandler({})` by default so ambient proxies cannot hijack NAS traffic). Add a loopback redirect-trap test verifying 0 hits on redirect target.

### `S-03` — Plaintext `http://` Allowed Remotely & Unrestricted `--insecure-local` (Medium)
- **Location**: `src/syno/config.py:45-57` (`validate_base_url`), `src/syno/client.py:149-158` (`SynologyClient._build_ssl_context`)
- **Detail**:
  1. `validate_base_url` accepts `http://` for **any** hostname without requiring loopback or explicit opt-in, and does not reject control characters/whitespace or embedded path prefixes beyond trailing slash stripping.
  2. `_build_ssl_context` disables certificate and hostname verification (`CERT_NONE`, `check_hostname = False`) for any target URL (even public internet domains) whenever `allow_insecure_local=True` (lines 151–154 contain a `pass` stub).
- **Concrete Scenario**: A misconfigured `SYNO_URL=http://nas.example.com:5000` silently transmits `SYNO_PASSWORD`, `SYNO_OTP_CODE`, `_sid`, and `X-SYNO-TOKEN` in cleartext. Passing `--insecure-local` against a remote DDNS/WAN endpoint exposes credentials to active MITM interception.
- **Remediation**: Require `https://` by default in `validate_base_url`, allowing `http://` only for loopback (or explicit `--insecure-local` with clear warning on RFC 1918 / `.local` hosts). Reject control chars in URLs and restrict `allow_insecure_local` to loopback/private/link-local addresses (or require a distinct flag for non-LAN hosts).

### `S-04` — Pre-Policy Login, Unhandled Crashes & Unbounded Input in MCP Server (Medium)
- **Location**: `src/syno/mcp_server.py:74-108,119,126,156`, `src/syno/catalog.py:419`
- **Detail**:
  1. **Policy check runs *after* `login()`**: `mcp_server.py:95` enters `with SynologyClient(config) as client:`, triggering `SYNO.API.Auth.login` (lines `client.py:288-290`) **before** `client.call()` evaluates `is_read_only_call(safe_api, safe_method)`. Even blocked writes or unauthenticated `SYNO.API.Info` queries initiate a DSM login/logout roundtrip — consuming single-use TOTP `otp_code`s, risking Auto Block lockouts, and leaking auth status before policy denial.
  2. **Crash vectors**: `int(arguments.get("limit", 15))` (`mcp_server.py:81`) is outside any `try/except`; `category.strip()` (`catalog.py:419`) raises `AttributeError` if `category` is non-string; `int(version)` (`mcp_server.py:99`) raises `TypeError` on list/dict; `handle_jsonrpc_message` does not validate non-dict `params` (`119`) or `protocolVersion` type (`126`), and echoes arbitrary `protocolVersion` values.
  3. **Unbounded request size**: `for raw_line in in_stream:` (`mcp_server.py:156`) has no byte limit before `json.loads`, enabling memory exhaustion via an oversized stdio frame.
- **Remediation**: Validate all tool arguments strictly (`isinstance` checks rejecting `bool` for `int`), check `is_read_only_call` and the dual-lock *before* instantiating/logging into `SynologyClient`, skip `login()` for `SYNO.API.Info`, cap incoming stdio line bytes (e.g., 1 MB), validate `protocolVersion` against supported MCP versions, and return `-32602` for invalid `params`.

### `S-05` — `UNKNOWN -> PASS` Coercion on Empty/Partial `SYNO.DSM.Info` in `audit.py` (Medium)
- **Location**: `src/syno/audit.py:45-57` (`run_audit`)
- **Detail**: When `SYNO.DSM.Info.getinfo` returns `{}` (or omits `version_string`, `version`, `temperature`, and `temperature_warn`), lines 52–57 fall straight into the `else` branch and emit status **`PASS`** with detail `"DSM unknown; temp=n/aC"`. Note also line 54 `isinstance(temp, (int, float))` matches Python `bool` (`True`/`False`). Additionally, lines 96, 111, and 128 emit `FAIL` (rather than `UNKNOWN`) when individual pool/disk/backup objects omit `status`/`last_bkp_result` entirely (safe from false `PASS`, but inaccurately conflates missing fields with failures).
- **Concrete Scenario**: A DSM firmware change or partial/scrubbed response returning `{}` reports `dsm-info` as `PASS`, violating the repository's core invariant (`UNKNOWN` must never be coerced to `PASS` / `HEALTHY`).
- **Remediation**: Emit `UNKNOWN` when `temp_warn` is not a `bool` and `temp` is missing/non-numeric (or `isinstance(temp, bool)`) or when version metadata is absent. Distinguish missing per-item status fields as `UNKNOWN` rather than `FAIL` in storage, SMART, and Hyper Backup checks. Add unit tests covering `{}` and `{"temperature": True}`.

### `S-06` — Secret Redaction Gaps & `_sid` in `GET` Query Strings (Medium)
- **Location**: `src/syno/client.py:44-47,92-98,196-197,333-334`, `src/syno/mcp_server.py:67-68`
- **Detail**:
  1. `_SECRET_TEXT_RE` (`client.py:44-47`) omits `Cookie`, `Set-Cookie`, `Authorization`, and `did` (even though `_SECRET_KEYS` at `28-42` includes them).
  2. `redact_text` (`92-98`) replaces literal `extra_secrets` only (missing URL-encoded, `quote_plus`, and JSON-escaped forms) and does not sort candidates longest-first (risking partial redaction when one secret is a substring of another).
  3. `_tool_result` (`mcp_server.py:68`) calls `redact_data(payload)` without passing `config` secrets (`password`, `otp_code`).
  4. `_raw_request` sends `_sid` in the URL query string on `GET` requests (`client.py:197,334`), exposing session tokens to HTTP access logs and proxy logs.
- **Remediation**: Extend `_SECRET_TEXT_RE` to cover `Cookie`/`Set-Cookie`/`Authorization`/`did`; add URL-encoded and JSON-escaped variants sorted longest-first in `redact_text`; pass `config` secrets into `_tool_result`; prefer `POST` form bodies (or `Cookie: id=<sid>` over TLS) when transmitting `_sid` for authenticated API calls.

### `S-07` — Unpinned `cgi_path` Override in `SynologyClient.call` & `syno_execute` (Medium)
- **Location**: `src/syno/client.py:129-135,319-321`, `src/syno/mcp_server.py:56,91,100`
- **Detail**: `validate_cgi_path` blocks `..` segments and enforces `^[A-Za-z0-9._/-]+\.cgi$`, but `call()` accepts any caller-supplied `cgi_path` even when the `(api, method)` pair is known in `API_REGISTRY`.
- **Concrete Scenario**: An MCP prompt injection or caller passing `api="SYNO.DSM.Info"`, `method="getinfo"`, and a legacy CGI path like `cgi_path="FileStation/file_delete.cgi"` (or another specialized CGI endpoint that dispatches based on file path/extra params rather than `api`) bypasses the catalog binding of `(api, method)` to `entry.cgi` / `query.cgi`.
- **Remediation**: When `entry` exists in `API_REGISTRY`, reject (or ignore) `cgi_path` overrides that do not match `entry.path` (at least in read-only mode and in `mcp_server.py`).

### `S-08` — Unclosed Sockets, Uncaught HTTP Exceptions & Mock Server TLS Wrapping (Low)
- **Location**: `src/syno/client.py:215-237,257,338`, `src/syno/mock_server.py:704-720`
- **Detail**:
  1. `client.py:215-228` catches `HTTPError` without calling `exc.close()` on retry or final error.
  2. `client.py:229-236` does not catch `http.client.HTTPException` (e.g., `RemoteDisconnected`, `IncompleteRead`, `BadStatusLine`) or `OSError`, so dropped connections propagate uncaught past `mcp_server.py:106` and terminate the MCP server.
  3. `client.py:257,338` executes `int(payload.get("error", {}).get("code", 0))`, crashing with `AttributeError`/`ValueError` if `error` is non-dict or `code` is non-numeric.
  4. `mock_server.py:707` wraps the listening socket directly (`server.socket = ctx.wrap_socket(...)`), performing TLS handshakes synchronously on the accept thread and emitting `ResourceWarning: unclosed <ssl.SSLSocket ...>` observed live during `test_mock_simulation.py`.
- **Remediation**: Close `HTTPError` in `finally`; catch `(URLError, http.client.HTTPException, ssl.SSLError, TimeoutError, OSError)` in `_raw_request` and wrap as `SynologyApiError`; guard `error` dict/`code` parsing safely; wrap accepted client sockets per-thread in `MockSynologyServer` with `daemon_threads = True` and explicit `try/finally` socket close.

### `S-09` — Shell & PowerShell Snippet Hardening Gaps (Low)
- **Location**: `scripts/snippets/powershell.ps1:22-33,49-51`, `scripts/snippets/curl.sh:6-29`
- **Detail**:
  - `powershell.ps1`: `Test-SynoApiInfo` does not configure TLS 1.2 (preserving `SystemDefault`) for Windows PowerShell 5.1, omits `-MaximumRedirection 0`, permits `http://` to any host, and omits UserInfo/query/fragment checks. `Confirm-SynoSharePath` blocks `..` and `\r\n`, but misses `%2e%2e`, `\`, and control chars (`\x00-\x1F\x7F`).
  - `curl.sh`: Uses `--fail-with-body` (introduced in curl 7.76.0, unavailable on older DSM 7.0/7.1 hosts) and permits `http://` silently without warning or restricting to `--proto '=https,http'`.
- **Remediation**: Mirror `validate_base_url` / `-MaximumRedirection 0` / TLS 1.2+ (`SystemDefault`-safe) in `powershell.ps1`, add iterative percent-decoding + backslash/control-char checks to `Confirm-SynoSharePath`, and document curl >= 7.76 (or fall back to `--fail`) + warn on non-loopback `http://` in `curl.sh`.

### `S-10` — DSM BusyBox `ash` Script Bugs & Doc Drift (Low)
- **Location**: `scripts/dsm/diagnostics/get_storage_smart_summary.sh:19`, `scripts/dsm/backup/check_hyperbackup_status.sh:6-11`, `scripts/dsm/containers/get_container_status.sh:2,11`
- **Detail**:
  1. `get_storage_smart_summary.sh:19` loops over `/dev/sata[0-9]*`, which matches partition device nodes such as `/dev/sata1p1` on DSM 7.x, causing spurious `smartctl -H` failures labeled `"UNKNOWN: smartctl failed (may require root)"`.
  2. `check_hyperbackup_status.sh:7` checks `''|*[!0-9]*`, allowing `MAX_LINES=0` despite saying `"must be a positive integer"`.
  3. `get_container_status.sh:2` comment states `"and restart counts"`, but line 11 `--format 'table {{.Names}}\t{{.Image}}\t{{.Status}}'` does not output restart counts.
- **Remediation**: Match whole drives only (e.g., skip `*[0-9]p[0-9]*` or use `/dev/sata[0-9]`), reject `MAX_LINES -lt 1`, and either add restart-count inspection (`docker inspect`) or align the comment in `get_container_status.sh`.

### `S-11` — Repository Validator (`validate_repo.py`) Gaps (Low)
- **Location**: `tools/validate_repo.py:44-49,51,138-153,171-173,225-234`
- **Detail**:
  - `MD_LINK_RE` scans **all** `.md` files (including `audits/` and inside fenced code blocks/inline code), treats `file://` URLs as relative filesystem paths, and does not verify `resolved.relative_to(ROOT)` to block links escaping the repository root.
  - `SECRET_PATTERNS` checks only 4 patterns (omits JWTs, `SYNO_PASSWORD=`, `_sid=`, Slack tokens, `gho_`/`ghs_` tokens).
  - Line 140 calls `p.read_bytes()` without a size guard or binary skip.
  - Line 172 checks `(ROOT / sp).is_file()` without enforcing that `script_path` matches the companion `.sh` stem of its `.meta.json`.
- **Remediation**: Strip fenced/inline code before link checking, skip `file://` and external schemes, enforce `relative_to(ROOT)`, skip non-audit or document audit link policy explicitly, verify companion `.sh` stem matching, cap scanned file size, and expand `SECRET_PATTERNS`.

### `S-12` — Simulator, CLI & Catalog Hygiene Notes (Info)
- `src/syno/mock_server.py:411,696`: `int(params.get("id", "1") or "1")` and `int(self.headers.get("Content-Length", "0") or "0")` lack error handling for non-numeric or negative inputs (silenced by `_QuietTLSServer.handle_error`).
- `src/syno/cli.py:135,149`: `cmd_inventory` fetches `SYNO.Storage.CGI.Storage` and emits it in JSON mode, but omits `storage` from the table summary loop.
- `src/syno/cli.py:204,222-226`: `cmd_mock_server` accepts arbitrary `--host` (e.g., `0.0.0.0`) while printing mock username/password/OTP to stdout; restrict default/warning to loopback.
- `src/syno/catalog.py:186`: `SYNO.Core.TaskScheduler.get_output` is in the read-only allowlist. Task Scheduler stdout/stderr from root jobs can contain sensitive tokens; verify least-privilege DSM account scope before exposing to an LLM.

## 5. Repo-Specific Invariant Audit

| Invariant | Status | Notes |
| :--- | :--- | :--- |
| **`(api, method)` read-only allowlist & bypass resistance** | **PARTIAL** | `catalog.py:382-387` properly allowlists exact lowercase `(api, method)` pairs and excludes `SYNO.API.Auth`. Bypassed in practice via `S-01` (`bool("false")`), `S-04` (login before guard), and `S-07` (`cgi_path` override). |
| **MCP dual-lock & zero CWD `.env` auto-load** | **FAIL (`S-01`)** | Zero CWD `.env` auto-load is cleanly enforced (`cli.py:193`, `auto_env_default=False`), and `SYNO_MCP_ALLOW_WRITES` is excluded from `.env` allowlist (`config.py:12-22`). However, `confirm_write` truthiness coercion (`S-01`) breaks the dual-lock. |
| **Secret/session redaction** | **PARTIAL (`S-06`)** | `_SECRET_KEYS` covers `passwd`, `password`, `otp_code`, `sid`, `_sid`, `synotoken`, `x-syno-token`, `cookie`, `set-cookie`, `authorization`, `did`. Text redaction (`redact_text`) lacks Cookie/Authorization/did, URL/JSON-escaped forms, and longest-first ordering; `_sid` travels in query string on `GET`. |
| **TLS default & URL/SSRF validation** | **FAIL (`S-02`, `S-03`)** | Default SSL context enforces verification (`client.py:161`), and tests confirm self-signed cert rejection. However, `urlopen` follows redirects (`S-02`), `validate_base_url` allows plaintext remote `http://` (`S-03`), and `--insecure-local` is not restricted to LAN/loopback. |
| **BusyBox `ash` POSIX `sh` compliance** | **PASS (minor bug `S-10`)** | Static scan of all `scripts/dsm/*/*.sh`, `scripts/_templates/template.sh`, and `scripts/snippets/*.sh` found no Bashisms (`[[` matched only POSIX ERE `[[:space:]]` in `check_dsm_exposure.sh:16`). CI enforces `sh -n` and `shellcheck -s sh`. Minor DSM partition-glob bug in `S-10`. |
| **PS 5.1 / 7+ snippet compatibility** | **PASS (with notes `S-09`)** | `scripts/snippets/powershell.ps1` uses no PS7-only syntax and sets `Set-StrictMode -Version Latest`, and CI runs `PSScriptAnalyzer` on PS 5.1. Missing `SystemDefault`-safe TLS 1.2 guard and `-MaximumRedirection 0`. |
| **`UNKNOWN` never coerced to `HEALTHY`** | **FAIL (`S-05`)** | `audit.py` preserves `UNKNOWN` on `SynologyError` (error 105 least-privilege test passes), non-bool flags, and missing arrays — **except** `SYNO.DSM.Info` empty/partial payloads (`audit.py:49-57`) emit `PASS`. |
| **AI ↔ Human parity matrix** | **PASS** | `knowledge/parity-matrix.md` maps both MCP tools (`syno_search`, `syno_execute`) and all 5 skills (`syno-webapi`, `syno-storage-backup`, `syno-apps-containers`, `syno-ssh-tasks`, `syno-web-ui`) to concrete CLI scripts/snippets/runbooks; enforced by `test_repo_structure.py`. |
| **Git SHA-256 handling** | **PASS** | `HEAD` is a 64-char SHA-256 commit ID; no 40-char SHA-1 commit regexes exist in repo tooling. |
| **Mock simulator/socket lifecycle & test suite** | **PARTIAL (`S-08`)** | Covers all 28 APIs and 7 scenarios over real TLS, including subprocess CLI/MCP and `curl.sh` checks. Listening-socket TLS wrapping causes blocking accept-thread handshakes and `ResourceWarning: unclosed <ssl.SSLSocket>` warnings during `test_mock_simulation.py`. |

## 6. Strengths & Verified-Clean Areas

- **Strong `.env` isolation**: `config.py:12-22,159-168` strictly allowlists connection keys in `.env`, never mutates `os.environ`, excludes `SYNO_MCP_ALLOW_WRITES` and `SYNO_ALLOW_INSECURE_LOCAL` from `.env`, and MCP (`cli.py:193`) disables CWD `.env` auto-loading.
- **Explicit `(api, method)` allowlist design**: Correctly recognizes that DSM uses `POST` on `/webapi/entry.cgi` for reads and writes, excludes `SYNO.API.Auth` from generic `execute`, and blocks unknown APIs/methods by default.
- **Safe HTML audit rendering**: `src/syno/audit.py:179-221` applies `html.escape` to all dynamic values (verified by XSS test in `tests/test_audit_and_cli.py`).
- **Windows cp1252 MCP resilience**: `serve_stdio` strips UTF-8 BOM and writes strictly ASCII-escaped JSON (`ensure_ascii=True`), verified in Windows PS 5.1 CI with `PYTHONUTF8` cleared.
- **Solid CI hygiene**: `.github/workflows/ci.yml` sets `permissions: contents: read`, `persist-credentials: false`, `concurrency`, `timeout-minutes: 15`, `compileall`, `build_catalog.py --check`, `validate_repo.py`, `syno_mock_server.py --self-test`, `sh -n` + `shellcheck -s sh`, and Windows PS 5.1 `PSScriptAnalyzer`.

## 7. Prioritized Remediation Roadmap

### `P0` — Blocking Issues (Fix Before Any Live/Write Deployment)
1. **`S-01`**: Replace `bool(arguments.get("confirm_write", False))` with strict `isinstance(..., bool)` validation in `src/syno/mcp_server.py:88`; add negative tests for `"false"`, `"0"`, `1`.
2. **`S-02`**: Install a `_NoRedirectHandler` + default `ProxyHandler({})` opener in `src/syno/client.py:206` to eliminate redirect-driven token/credential leakage, HTTPS downgrade, and SSRF.
3. **`S-03`**: Enforce `https://` by default in `src/syno/config.py:45-57` (loopback or explicit opt-in for `http://`) and restrict `--insecure-local` to loopback/RFC 1918/link-local hosts.
4. **`S-04`**: Move `(api, method)` allowlist and dual-lock checks *before* `SynologyClient.__enter__()` / `login()` in `src/syno/mcp_server.py:95`, skip login for `SYNO.API.Info`, guard `int()`/`str` parsing (`limit`, `category`, `version`), validate `params`/`protocolVersion`, and cap incoming stdio line length.

### `P1` — Security & Invariant Hardening
1. **`S-05`**: Fix `src/syno/audit.py:49-57` so missing/incomplete `SYNO.DSM.Info` payloads emit `UNKNOWN` instead of `PASS` (and reject `bool` for `temperature`).
2. **`S-06`**: Expand `redact_text` (`src/syno/client.py:44-47,92-98`) for `Cookie`/`Set-Cookie`/`Authorization`/`did`, URL/JSON-escaped forms, and longest-first replacement; pass config secrets to `_tool_result`; prefer POST/Cookie over URL query for `_sid`.
3. **`S-07`**: Reject `cgi_path` overrides that differ from the cataloged `entry.path` for registered APIs in `src/syno/client.py:320`.
4. **`S-08`**: Close `HTTPError` cleanly, catch `HTTPException`/`OSError` in `_raw_request`, safely parse non-dict `error` payloads, and wrap accepted sockets per-thread in `MockSynologyServer` to eliminate `ResourceWarning`s.

### `P2` — Script, Validator & Documentation Polish
1. **`S-09`**: Add PS 5.1 `SystemDefault`-safe TLS 1.2 guard, `-MaximumRedirection 0`, HTTPS check, and tighter `Confirm-SynoSharePath` validation in `powershell.ps1`; address `--fail-with-body` version note and `http://` warning in `curl.sh`.
2. **`S-10`**: Exclude partition nodes from `/dev/sata[0-9]*` in `get_storage_smart_summary.sh`, reject `MAX_LINES=0` in `check_hyperbackup_status.sh`, and reconcile `get_container_status.sh` comment/output.
3. **`S-11`**: Upgrade `tools/validate_repo.py` link checking (code-fence strip, `file://` skip, root-escape check), companion stem enforcement, binary/size guard, and expanded secret regexes.
4. **`S-12`**: Validate mock server `id`/`Content-Length`, add `storage` to `inventory` table view, warn on non-loopback `--host` in `mock-server`, and document `TaskScheduler.get_output` sensitivity.
