# TitanHold Synology DSM (`titanhold-synology`) — Independent Security & Architecture Audit

- **Model ID**: `gemini-4-carbon-high`
- **Audit Date**: `2026-12-22`
- **Repository**: `adpaolucci/titanhold-synology`
- **HEAD Commit (SHA-256)**: `0efef932648160a0ee15bd647977e6fce1434e5d20792c8861643b0fa49345a3`
- **Executive Verdict**: `NO-GO`
- **Overall Score**: `72/100`

---

## 1. Executive Summary & Audit Scope

`titanhold-synology` is a zero-dependency Python 3.11+ toolkit and Antigravity plugin for Synology DSM 7.x NAS devices, comprising a 28-entry `SYNO.*` WebAPI catalog with `(api, method)` read-only gating (`src/syno/catalog.py`), an HTTPS/WebAPI client (`src/syno/client.py`), a 2-tool stdio JSON-RPC 2.0 MCP server (`src/syno/mcp_server.py`), a posture auditor (`src/syno/audit.py`), a real-TLS loopback DSM 7.x simulator (`src/syno/mock_server.py`), 5 BusyBox `ash` DSM Task Scheduler scripts (`scripts/dsm/`), cross-platform shell/PowerShell snippets (`scripts/snippets/`), 6 declarative blueprints, and a 12-document knowledge base.

While the overall surface architecture — particularly the `(api, method)` allowlist concept, zero CWD `.env` auto-loading in `cmd_mcp`, strict `.env` key allowlisting, and multi-scenario TLS mock testing — is thoughtfully designed, a fresh source-level and runtime verification audit of `HEAD` (`0efef932648160a0ee15bd647977e6fce1434e5d20792c8861643b0fa49345a3`) uncovered **11 findings** (`0 Critical`, `4 High`, `5 Medium`, `2 Low`), including **direct violations of Mandatory Engineering & Safety Invariants 1, 2, 3, and 5** in `AGENTS.md`:

1. **`S-01` (High — Violates Invariant 3)**: `validate_base_url` accepts plaintext `http://` URLs for any remote or LAN NAS even when `allow_insecure_local` is `False`, causing `SynologyClient.login()` to transmit `passwd` and `otp_code` in cleartext over the network (`urllib.request.urlopen` ignores `context=self._ssl_ctx` on `http://`).
2. **`S-02` (High — Violates Invariant 1)**: `_handle_tool_call` in `src/syno/mcp_server.py:88` evaluates `confirm_write = bool(arguments.get("confirm_write", False))` without type-checking `isinstance(..., bool)`. When `SYNO_MCP_ALLOW_WRITES=1`, passing string `"false"` or `"0"` evaluates to `True` in Python and **bypasses the second lock of the MCP dual-lock**; furthermore, malformed `limit` or `version` types raise uncaught `ValueError`/`TypeError` exceptions that terminate the MCP server process.
3. **`S-03` (High — Violates Invariant 2)**: `_SECRET_TEXT_RE` in `src/syno/client.py:44-47` fails to redact `Cookie:` / `Set-Cookie:` / `Authorization:` headers entirely, and its negated character class `[^\s&;,'\"}\]]+` fails to match **any** single-quoted, double-quoted, or JSON-encoded secret (`passwd="..."`, `_sid='...'`, `{"sid": "..."}`).
4. **`S-04` (High — Violates Invariants 1 & 2)**: `SynologyClient._raw_request` calls bare `urllib.request.urlopen`, which automatically follows cross-origin and `https -> http` HTTP 301/302/307/308 redirects while forwarding `X-SYNO-TOKEN`, honors ambient `HTTPS_PROXY` variables, allows overriding `cgi_path` to arbitrary `/webapi/*.cgi` targets during read-only calls, and executes live NAS `login()`/`logout()` (consuming single-use TOTP `SYNO_OTP_CODE`) *before* checking the offline `(api, method)` read-only allowlist.
5. **`S-05` (Medium — Violates Invariant 5)**: `run_audit` in `src/syno/audit.py:49-57` coerces missing version and thermal telemetry (e.g., `dsm_info == {}`) into `status="PASS"` (`"DSM unknown; temp=n/aC"`).

Because multiple core safety invariants documented in `AGENTS.md` can currently be bypassed in live operation, the executive verdict is **`NO-GO`** for production NAS deployment until `P0` findings (`S-01` through `S-05`) are remediated.

### Audit Scope Inspected
- **Python Core & CLI Wrappers**: `src/syno/__init__.py`, `src/syno/catalog.py`, `src/syno/config.py`, `src/syno/client.py`, `src/syno/mcp_server.py`, `src/syno/audit.py`, `src/syno/cli.py`, `src/syno/mock_server.py`, and all 8 `scripts/syno*.py` entrypoints.
- **DSM Shell & Cross-Platform Snippets**: All 5 `scripts/dsm/*/*.sh` + `.meta.json` pairs, `scripts/_templates/template.{sh,meta.json}`, `scripts/snippets/curl.sh`, `scripts/snippets/ssh_diagnostics.sh`, `scripts/snippets/powershell.ps1`.
- **Validators, Tests, Blueprints & Docs**: `tools/validate_repo.py`, `tools/build_catalog.py`, all 6 `tests/test_*.py` suites, `.github/workflows/ci.yml`, `PSScriptAnalyzerSettings.psd1`, `schemas/*.json`, all 6 `blueprints/**/*.json`, `plugin.json`, `.agents/skills.json`, `mcp_config.example.json`, `skills/*/SKILL.md`, `docs/*.md`, `knowledge/*.md`, `AGENTS.md`, `rules/AGENTS.md`.

---

## 2. Findings Summary Table

| ID | Severity | Category | File(s) | One-Line Summary |
| :--- | :--- | :--- | :--- | :--- |
| `S-01` | High | Security / Cleartext Credentials | `src/syno/config.py`, `src/syno/client.py`, `scripts/snippets/curl.sh`, `scripts/snippets/powershell.ps1` | `http://` URLs are accepted by default for any remote/LAN host without `--insecure-local`, transmitting `passwd`, `otp_code`, `_sid`, and `X-SYNO-TOKEN` in cleartext. |
| `S-02` | High | Security / MCP Dual-Lock Bypass & DoS | `src/syno/mcp_server.py` | `bool("false") == True` on `confirm_write` unlocks mutating MCP calls when `SYNO_MCP_ALLOW_WRITES=1`; bad `limit`/`version` types crash the MCP server, and stdio line reads are unbounded. |
| `S-03` | High | Security / Secret Redaction Bypass | `src/syno/client.py` | `redact_text` leaves `Cookie` headers, JSON `"sid"`/`"passwd"` fields, quoted `passwd="..."`/`_sid='...'` tokens, URL-encoded passwords, and `<4`-char secrets completely unredacted. |
| `S-04` | High | Security / Redirect Token Leak, CGI Override & Pre-Guard Login | `src/syno/client.py`, `src/syno/mcp_server.py` | Bare `urlopen` follows cross-origin/downgrade redirects carrying `X-SYNO-TOKEN`, read-only calls allow arbitrary `cgi_path` overrides, and `syno_execute` logs into the NAS (burning TOTP codes) before checking the read-only allowlist. |
| `S-05` | Medium | Invariant Violation / `UNKNOWN -> PASS` | `src/syno/audit.py` | Missing DSM version and missing thermal telemetry (`dsm_info == {}`) are coerced to `PASS` (`"DSM unknown; temp=n/aC"`), and non-dict list entries raise uncaught `AttributeError`. |
| `S-06` | Medium | Reliability / TLS Socket Leak | `src/syno/client.py`, `src/syno/mock_server.py` | `except HTTPError as exc:` in `SynologyClient._raw_request` never closes `exc`, leaking `ssl.SSLSocket` file descriptors on every HTTP 429/4xx/5xx response. |
| `S-07` | Medium | Correctness / DSM Shell Diagnostics | `scripts/dsm/diagnostics/get_storage_smart_summary.sh`, `scripts/dsm/backup/check_hyperbackup_status.sh` | `/dev/sata[0-9]*` globs partitions (`/dev/sata1p1`), failing SMART drives (`smartctl` exit >= 8) are masked as `"UNKNOWN"` with `exit 0`, and `MAX_LINES=0` passes validation. |
| `S-08` | Medium | Compatibility / Shell & PS 5.1 Snippets | `scripts/snippets/curl.sh`, `scripts/snippets/powershell.ps1` | `curl.sh` uses `--fail-with-body` (unsupported on `curl < 7.76` / older DSM 7.x) without timeouts; `powershell.ps1` lacks PS 5.1 TLS 1.2 setup, `-MaximumRedirection 0`, and URL query/credential guards. |
| `S-09` | Medium | Security & Operations / CLI Hygiene | `src/syno/cli.py` | `cmd_mock_server` prints raw `password` and `otp_code` to stdout without redaction and allows `--host 0.0.0.0`; `cmd_audit` always exits `0` even when `FAIL > 0`. |
| `S-10` | Low | Schema & Validator Blind Spots | `scripts/_templates/template.meta.json`, `tools/validate_repo.py` | `template.meta.json` uses string `"default": "0"` for boolean `DRY_RUN`; `validate_repo.py` misses default-type mismatches, `script_path` pairing, repo-root link containment, code-fence link exclusion, bare `\r`, and `SYNO_*` secrets. |
| `S-11` | Low | CI Test Coverage | `.github/workflows/ci.yml` | CI omits PowerShell 7 (`pwsh`) verification on `scripts/snippets/powershell.ps1` and does not fail on Python `ResourceWarning` socket leaks. |

---

## 3. Detailed Findings

### `S-01` — Cleartext `http://` Accepted by Default Without `--insecure-local` (Transmitting `passwd`, `otp_code`, `_sid`, and `X-SYNO-TOKEN` Unencrypted)
- **Severity**: High
- **Category**: Security / Transport Layer Security (Violates `AGENTS.md` Invariant 3)
- **Verified Location(s)**:
  - `src/syno/config.py:45-58` (`validate_base_url`)
  - `src/syno/client.py:148-162` (`_build_ssl_context`), `189-206` (`_raw_request`), `240-256` (`login`)
  - `scripts/snippets/curl.sh:7-13`
  - `scripts/snippets/powershell.ps1:27-29`
- **Failure / Attack Scenario**:
  1. `AGENTS.md` Invariant 3 mandates that TLS verification stays on by default and may only be relaxed on a trusted LAN with explicit `--insecure-local` / `SYNO_ALLOW_INSECURE_LOCAL=1`.
  2. However, `validate_base_url` (`src/syno/config.py:51-52`) unconditionally accepts `"http"` alongside `"https"` (`if parsed.scheme not in ("https", "http"):`), regardless of whether `allow_insecure_local` is `False` or whether the hostname is a remote public address (e.g., `http://nas.branch.example.com:5000`).
  3. When `SynologyClient.login()` runs (`src/syno/client.py:240-255`), Python's `urllib.request.urlopen` (`line 206`) ignores `context=self._ssl_ctx` completely for `http://` URLs and transmits `account`, `passwd`, `otp_code`, `_sid`, and `X-SYNO-TOKEN` in unencrypted cleartext HTTP across the network with zero warning or opt-in check. Both `scripts/snippets/curl.sh:8` and `scripts/snippets/powershell.ps1:27` repeat the same `http://` acceptance.
- **Remediation**:
  - Require `https://` by default in `validate_base_url`, `SynologyClient.__init__`, `curl.sh`, and `powershell.ps1`. Only permit `http://` when `allow_insecure_local=True` **and** the target host is loopback (`127.0.0.1`, `::1`, `localhost`) or an explicitly opted-in private RFC 1918/4193 LAN address.

### `S-02` — MCP Dual-Lock Bypass via `bool("false") == True` Type Coercion and Unhandled MCP Server Crash Vectors
- **Severity**: High
- **Category**: Security / Access-Control Bypass & Denial of Service (Violates `AGENTS.md` Invariant 1)
- **Verified Location(s)**:
  - `src/syno/mcp_server.py:74-108` (`_handle_tool_call`)
  - `src/syno/mcp_server.py:112-148` (`handle_jsonrpc_message`)
  - `src/syno/mcp_server.py:150-178` (`serve_stdio`)
- **Failure / Attack Scenario**:
  1. **Dual-lock bypass on string `"false"` / `"0"`**: Although `TOOLS[1]["inputSchema"]` declares `"confirm_write": {"type": "boolean", "default": False}` (`src/syno/mcp_server.py:59`), the stdio JSON-RPC dispatcher performs **no JSON Schema validation** on `arguments`. Instead, line `88` executes `confirm_write = bool(arguments.get("confirm_write", False))`. In Python, `bool("false")`, `bool("0")`, and `bool("no")` all evaluate to **`True`**. When an operator enables `SYNO_MCP_ALLOW_WRITES=1` expecting per-call `confirm_write=true` protection, any client or LLM passing `"confirm_write": "false"` unlocks the second lock and executes mutating/destructive DSM calls (e.g., `SYNO.Core.System.reboot`, `SYNO.FileStation.Delete.delete`). Verified empirically against `handle_jsonrpc_message`.
  2. **Uncaught process-killing exceptions**:
     - In `syno_search` (`line 81`), `limit=int(arguments.get("limit", 15))` runs outside any `try`/`except`; passing `{"limit": "bad"}` or `{"limit": null}` raises an uncaught `ValueError` or `TypeError` that terminates the entire `syno_mcp_server.py` process.
     - In `syno_execute` (`lines 99, 106`), `int(version)` raises `TypeError` if `version` is an object/list (not caught by `except (SynologyError, ValueError)` at line `106`), and `isinstance(True, int)` allows boolean `version: true` to silently coerce to `version=1`.
     - Unknown or secret-carrying tool arguments (e.g., `{"passwd": "..."}`) are silently ignored rather than rejected (`additionalProperties: False` in `inputSchema` is not enforced at runtime).
  3. **Unbounded stdio line read**: `for raw_line in in_stream:` (`line 156`) buffers arbitrarily large input without a newline until memory exhaustion.
- **Remediation**:
  - Enforce strict runtime schema validation on tool `arguments`: reject unknown keys (`additionalProperties: False`), require `type(val) is bool` for `confirm_write`, `official_only`, and `detail`, require `type(val) is int` (excluding `bool`) within schema bounds for `limit` and `version`, require `http_method in ("GET", "POST")`, and wrap `handle_jsonrpc_message` in a top-level `except Exception` returning a redacted JSON-RPC `-32603` error. Cap single JSON-RPC line length (e.g., 1 MiB) in `serve_stdio`.

### `S-03` — Secret & Session Redaction Bypass for `Cookie` Headers, JSON Payloads, Quoted Values, and URL-Encoded Passwords
- **Severity**: High
- **Category**: Security / Secret Hygiene (Violates `AGENTS.md` Invariant 2)
- **Verified Location(s)**:
  - `src/syno/client.py:28-47` (`_SECRET_KEYS`, `_SECRET_TEXT_RE`)
  - `src/syno/client.py:86-90` (`SynologyApiError.__init__`)
  - `src/syno/client.py:92-112` (`redact_text`, `redact_data`)
  - `src/syno/client.py:186-188, 225-237` (`_raw_request`)
- **Failure / Attack Scenario**:
  `AGENTS.md` Invariant 2 requires redacting `_sid`, `sid`, `passwd`, `password`, `otp_code`, `SynoToken`, `X-SYNO-TOKEN`, and `Cookie` headers across all logs, errors, and outputs. Four concrete bypasses were empirically verified against `redact_text`:
  1. **`Cookie`, `Set-Cookie`, `Authorization`, and `did` omitted from `_SECRET_TEXT_RE`**: While present in `_SECRET_KEYS` (`lines 37-40`), they are absent from `_SECRET_TEXT_RE` (`line 45`). Calling `redact_text("Cookie: id=live_session_token; did=device_token")` returns the string completely unmodified.
  2. **Quoted and JSON-formatted secrets bypass `_SECRET_TEXT_RE`**: Because `_SECRET_TEXT_RE` (`line 45`) requires `(?:...)\s*[=:]\s*([^\s&;,'\"}\]]+)`, any quote character immediately after `=` or `:` (or around a JSON key) prevents matching 1+ characters in the negated class. Thus `passwd="secret123"`, `_sid='tok123'`, and `'{"sid": "tok123", "passwd": "secret123"}'` all return **100% unredacted**.
  3. **URL-encoded secrets and `<4`-char passwords**: `_raw_request` URL-encodes form/query parameters (`urlencode` at `line 186`), turning `p@ss!` into `p%40ss%21`, whereas `redact_text` (`lines 95-97`) only searches raw `extra_secrets` (and skips secrets with `len(secret) < 4`).
  4. **`SynologyApiError.__init__` omits `extra_secrets`**: Line `87` calls `redact_text(message)` without `extra_secrets`, relying solely on `_SECRET_TEXT_RE`.
- **Remediation**:
  - Expand `_SECRET_TEXT_RE` to cover `cookie` / `set-cookie` header lines (`(?i)\b((?:set-)?cookie\s*:\s*)[^\r\n]+`), `authorization`, quoted key-value pairs (`["']?(?:passwd|password|otp_code|_sid|sid|synotoken|x-syno-token|did)["']?\s*[=:]\s*(?:"[^"]*"|'[^']*'|[^\s&;,'\"}\]]+)`), and include URL-encoded (`quote`, `quote_plus`) and JSON-escaped variants in `redact_text` (sorted longest-first without skipping non-empty configured secrets).

### `S-04` — Cross-Origin HTTP Redirect Token Leakage, Pre-Allowlist NAS Login (TOTP Burn), and Unvalidated `cgi_path` Override
- **Severity**: High
- **Category**: Security / Session Hijacking, Auth DoS & Guard Bypass
- **Verified Location(s)**:
  - `src/syno/client.py:19, 129-136, 189-206, 288-295, 308-336`
  - `src/syno/mcp_server.py:56, 91, 95-104`
  - `src/syno/cli.py:107-116`
- **Failure / Attack Scenario**:
  1. **Redirect token leakage & proxy exposure**: `SynologyClient._raw_request` invokes `urllib.request.urlopen(req, ...)` (`src/syno/client.py:206`) instead of a no-redirect, proxy-isolated opener. Python's default `HTTPRedirectHandler` automatically follows `301`/`302`/`303`/`307`/`308` redirects across hosts and `https:// -> http://` downgrades while preserving custom headers in `req.headers` — leaking `X-SYNO-TOKEN` (`line 192`) to redirect targets — and routes NAS requests through any ambient `HTTPS_PROXY` / `HTTP_PROXY` environment variable.
  2. **Live NAS login executed *before* `(api, method)` read-only enforcement**: Both `mcp_server.py:95` and `cli.py:107` enter `with SynologyClient(config) as client:` **before** calling `client.call(...)`. `__enter__` (`client.py:288-290`) immediately executes `self.login()` over the network — transmitting credentials, consuming the single-use 30-second TOTP `SYNO_OTP_CODE`, or incrementing DSM Auto Block failure counters — even when `client.call()` is about to reject the request locally with `SynologyReadOnlyError` (`client.py:312`) or `ValueError` (`client.py:308-309`), or when calling unauthenticated `SYNO.API.Info`.
  3. **Arbitrary `cgi_path` override in read-only mode**: `syno_execute` exposes `cgi_path` (`mcp_server.py:56, 100`), and `client.call()` (`client.py:320`) permits `cgi_path` to override the curated `entry.path` in `API_REGISTRY` even when `allow_writes` is `False` (for example, passing allowlisted `api="SYNO.API.Info", method="query"` while routing the authenticated request with `X-SYNO-TOKEN` and extra `params` to an arbitrary `/webapi/<legacy>.cgi` endpoint). Additionally, `params` key filtering at line `330` (`if k in ("api", "version", "method", "_sid"):`) is case-sensitive and whitespace-sensitive.
- **Remediation**:
  - Replace bare `urlopen` with `urllib.request.build_opener(ProxyHandler({}), HTTPSHandler(context=self._ssl_ctx), _NoRedirectHandler)` (disabling HTTP redirects and ambient proxies by default).
  - Perform `validate_api_name`, `validate_method_name`, and `is_read_only_call` / dual-lock verification **before** lazy-authenticating (and skip `login()` altogether when `safe_api == "SYNO.API.Info"`).
  - In read-only mode (`not (self.config.allow_writes and confirm_write)`), lock `resolved_cgi` strictly to `entry.path` from `API_REGISTRY` (rejecting custom `cgi_path` overrides), and filter reserved parameter keys case-insensitively (`k.strip().lower() in ("api", "version", "method", "_sid", "synotoken")`).

### `S-05` — `UNKNOWN` Telemetry Coerced to `PASS` on `dsm-info` and Unhandled Non-Dict List Entries in `src/syno/audit.py`
- **Severity**: Medium
- **Category**: Invariant Violation / Posture Audit Correctness (Violates `AGENTS.md` Invariant 5)
- **Verified Location(s)**:
  - `src/syno/audit.py:45-58` (`dsm-info` check)
  - `src/syno/audit.py:92-100, 107-115, 122-132, 139-149`
- **Failure / Attack Scenario**:
  1. `AGENTS.md` Invariant 5 states: *"Audit checks in `src/syno/audit.py` MUST never coerce missing/unreadable telemetry (`UNKNOWN`) to `PASS`/`HEALTHY`."*
  2. In `src/syno/audit.py:49-57`, when `SYNO.DSM.Info` returns an empty or partial dictionary `{}` (missing `version_string`/`version`, `temperature=None`, `temperature_warn=None`), `ver` falls back to `"unknown"`, neither `temp_warn is True` nor `isinstance(temp, (int, float)) and temp >= 65` triggers (also note `isinstance(True, int)` is `True` in Python), and line `57` appends `AuditCheck(..., status="PASS", detail="DSM unknown; temp=n/aC")`. Verified empirically (`status == "PASS"`).
  3. In checks 4–7 (`lines 96, 111, 128, 145`), list comprehensions iterate `pools`, `disks`, `tasks`, and `snap_list` calling `.get(...)` on each element without checking `isinstance(elem, dict)`, raising `AttributeError` on malformed items.
- **Remediation**:
  - In `dsm-info`, emit `status="UNKNOWN"` whenever DSM version is missing or both `temperature` (excluding `bool`) and `temperature_warn` are absent/`None`.
  - Guard all list-item inspections with `isinstance(item, dict)` (recording `UNKNOWN` if malformed items are encountered).

### `S-06` — Production `ssl.SSLSocket` and File-Descriptor Leak on `HTTPError` in `SynologyClient._raw_request`
- **Severity**: Medium
- **Category**: Reliability / Resource Lifecycle
- **Verified Location(s)**:
  - `src/syno/client.py:206-228` (`_raw_request`)
  - `src/syno/mock_server.py:665-675` (`_Handler._send_json`)
- **Failure / Attack Scenario**:
  - Running the repository's own test suite under Python 3.12 (`uv run --offline python -m unittest discover -s tests -v`) emits multiple `ResourceWarning: unclosed <ssl.SSLSocket ...>` warnings during `test_mock_simulation.py`.
  - Tracing allocations with `python -W default -X tracemalloc=10` pinpointed the root cause in `src/syno/client.py:206-228`: when `urlopen(...)` receives an HTTP error status (`429`, `404`, `502`, `503`, `504`), it raises `urllib.error.HTTPError` **before** entering `with urlopen(...) as resp:`. Because `HTTPError` wraps a live `http.client.HTTPResponse` and open `ssl.SSLSocket`, and `except HTTPError as exc:` neither closes `exc` before `continue` (`line 224`) nor before `raise SynologyApiError(...) from exc` (`lines 225-228`), every transient `429`/`5xx` retry and HTTP error leaks an open TLS socket until garbage collection.
- **Remediation**:
  - Wrap the `except HTTPError as exc:` handler body in `try: ... finally: exc.close()`, and add `self.send_header("Connection", "close")` + `self.close_connection = True` in `MockSynologyServer`'s `_Handler._send_json` (`src/syno/mock_server.py:669-675`).

### `S-07` — Partition Globbing (`/dev/sata[0-9]*`) and False-Zero Exit Codes on Failing SMART Drives in DSM Scripts
- **Severity**: Medium
- **Category**: Correctness / Endpoint Monitoring
- **Verified Location(s)**:
  - `scripts/dsm/diagnostics/get_storage_smart_summary.sh:19-30`
  - `scripts/dsm/backup/check_hyperbackup_status.sh:5-11, 14-33`
- **Failure / Attack Scenario**:
  1. In `get_storage_smart_summary.sh:19`, the glob `/dev/sata[0-9]*` matches partition block devices on DSM 7.x (`/dev/sata1p1`, `/dev/sata1p2`, `/dev/sata1p3`) in addition to whole drives (`/dev/sata1`), while `/dev/nvme[0-9]n[0-9]` misses controller character nodes (`/dev/nvme0`) used by `smartctl -d nvme` on several Synology models.
  2. When a physical disk actually fails SMART health (`SMART overall-health self-assessment test result: FAILED!`), `smartctl -H` returns a non-zero bitmask exit status (e.g., bit 3 = `8`, bit 4 = `16`). Line `23` (`smartctl -H "$dev" 2>/dev/null || printf '%s\n' "UNKNOWN: smartctl failed (may require root)"`) mislabels a genuinely failing disk as `"UNKNOWN"` and line `30` exits `0`, preventing DSM Task Scheduler's *"Send run details only when the script terminates abnormally"* notification from ever firing on a dying drive or degraded `/proc/mdstat` array.
  3. In `check_hyperbackup_status.sh:6-11`, `MAX_LINES=0` passes `''|*[!0-9]*)` even though the error message states `"MAX_LINES must be a positive integer"`, resulting in `tail -n 0` outputting zero log lines.
- **Remediation**:
  - Filter out partition device nodes (`case "$dev" in /dev/sata*p[0-9]*) continue ;; esac`), capture `smartctl -H` output and exit code separately to distinguish permission/open errors (bits 0–1, exit `1`–`2`) from genuine SMART health failures (bits 3–5, exiting non-zero so DSM Task Scheduler alerts trigger), and reject `0` in `MAX_LINES` (`''|0|*[!0-9]*)`).

### `S-08` — Portability & Hardening Gaps in `scripts/snippets/curl.sh` and `scripts/snippets/powershell.ps1`
- **Severity**: Medium
- **Category**: Compatibility & Transport Hardening
- **Verified Location(s)**:
  - `scripts/snippets/curl.sh:7-29`
  - `scripts/snippets/powershell.ps1:9-34`
- **Failure / Attack Scenario**:
  1. `scripts/snippets/curl.sh:23, 26` passes `--fail-with-body`, a flag added in `curl 7.76.0` that fails immediately with `unknown option` on DSM 7.0/7.1 systems, Ubuntu 20.04, Debian 11, and older admin jumpboxes; it also omits `--connect-timeout` / `--max-time`.
  2. `scripts/snippets/powershell.ps1:9-34` does not enable `Tls12` in `[System.Net.ServicePointManager]::SecurityProtocol` on Windows PowerShell 5.1 Desktop edition (where older `.NET Framework` defaults fail TLS negotiation against DSM 7.x Intermediate/Modern TLS profiles), does not reject UserInfo/query/fragment components on `$BaseUrl` before string-concatenating `$trimmed/webapi/query.cgi?...`, and omits `-MaximumRedirection 0` on `Invoke-RestMethod`.
- **Remediation**:
  - Replace `--fail-with-body` in `curl.sh` with portable `-fsS --connect-timeout 10 --max-time 30` (or version-detect `--fail-with-body`).
  - Add PS 5.1 `Tls12` protocol enablement (preserving `SystemDefault`), `UserInfo`/`Query`/`Fragment` rejection, `https://` default enforcement, and `-MaximumRedirection 0` to `scripts/snippets/powershell.ps1`.

### `S-09` — Plaintext Credentials Printed by `cmd_mock_server`, Non-Loopback `--host` Option, and Zero Exit Code on Failing Audits
- **Severity**: Medium
- **Category**: Security Hygiene & Operational CLI Behavior
- **Verified Location(s)**:
  - `src/syno/cli.py:163-185` (`cmd_audit`)
  - `src/syno/cli.py:202-228` (`cmd_mock_server`)
- **Failure / Attack Scenario**:
  1. Unlike all other commands in `src/syno/cli.py` that route output through `_emit_json` (`redact_data`), `cmd_mock_server` (`lines 218-227`) calls `print(json.dumps(info, ...))` directly, emitting raw `password` (including user-supplied `--password` values) and `otp_code` to stdout/logs, and exposes `--host` (`line 204`) allowing the mock server to be bound to `0.0.0.0` on untrusted networks.
  2. `cmd_audit` (`lines 171-181`) unconditionally returns `0` even when `report["summary"]["FAIL"] > 0`, making `scripts/syno_audit.py` unusable as a failing CI/RMM check without external JSON parsing.
- **Remediation**:
  - Restrict `cmd_mock_server` binding to loopback addresses (`127.0.0.1` / `::1` / `localhost`), redact or omit raw password values in stdout startup banners, and add `--fail-on {fail,warn,unknown}` (or exit `1` when `FAIL > 0`) in `cmd_audit`.

### `S-10` — `template.meta.json` Default-Type Mismatch and `tools/validate_repo.py` Validation Blind Spots
- **Severity**: Low
- **Category**: Schema & Validator Completeness
- **Verified Location(s)**:
  - `scripts/_templates/template.meta.json:19-26`
  - `tools/validate_repo.py:44-52, 117-128, 149, 171-174, 225-235`
- **Failure / Attack Scenario**:
  - `scripts/_templates/template.meta.json:19-26` declares variable `DRY_RUN` with `"type": "boolean"` but `"default": "0"` (a string rather than boolean `false` or integer type). `tools/validate_repo.py` did not catch this because `_check_json_against_schema` checks union types `["string", "integer", "boolean", "null"]` without verifying that `default` matches the sibling `type` field.
  - Additionally, `tools/validate_repo.py` does not verify that `script_path` in `<name>.meta.json` points to its own companion `<name>.sh` (only that *some* file exists at `ROOT / sp`, `line 172`), does not strip fenced code blocks before scanning `MD_LINK_RE` (`line 228`), does not verify `resolved.is_relative_to(ROOT.resolve())` on Markdown links (`line 232`, allowing `/etc/passwd`), checks only `b"\r\n"` (`line 149`, missing bare `\r`), and lacks secret patterns for hardcoded `SYNO_PASSWORD=` / `_sid=` tokens (`lines 44-49`).
- **Remediation**:
  - Change `DRY_RUN` in `template.meta.json` to `"type": "integer"` with `"default": 0` (or `"default": false` for `"boolean"`), and harden `tools/validate_repo.py` to enforce variable default-type matching, companion `script_path` equality, repo-root Markdown link containment, code-fence stripping, bare `\r` rejection, and `SYNO_*` secret regexes.

### `S-11` — Missing PowerShell 7 (`pwsh`) Validation and `ResourceWarning` Enforcement in CI
- **Severity**: Low
- **Category**: CI Coverage
- **Verified Location(s)**:
  - `.github/workflows/ci.yml:41-43, 85-106`
- **Failure / Attack Scenario**:
  - `AGENTS.md` Invariant 4 states: *"`scripts/snippets/powershell.ps1` must parse and run cleanly on both Windows PowerShell 5.1 and PowerShell 7+."* Currently `.github/workflows/ci.yml:85-106` parses and analyzes `powershell.ps1` under Windows PowerShell 5.1 (`shell: powershell`) only, never invoking `pwsh`.
  - Step `Run unit & real-TLS loopback E2E tests` (`.github/workflows/ci.yml:41-42`) runs `unittest` without `-W error::ResourceWarning`, allowing the `ssl.SSLSocket` leak (`S-06`) to pass CI unnoticed.
- **Remediation**:
  - Add a `shell: pwsh` parse/analyzer check step to `.github/workflows/ci.yml` and run `python -W error::ResourceWarning -m unittest discover -s tests -v` once `S-06` is fixed.

---

## 4. Repo-Specific Invariant Audit

| Invariant | Status | Evidence & Notes |
| :--- | :--- | :--- |
| **0. Git SHA-256 Object Format** | **PASS** | `git rev-parse --show-object-format` confirms `sha256` (`HEAD` is 64-char `0efef932...`). Zero hardcoded 40-char SHA-1 regexes in scripts, tools, or tests. CI uses SHA-256-compatible `actions/checkout` v7.0.1 with `persist-credentials: false`. |
| **1a. `(api, method)` Read-Only Allowlist Guard** | **PARTIAL (`S-04`)** | `_READ_ONLY_ALLOWLIST` (`src/syno/catalog.py:382-387`) strictly allowlists lowercase `(api, method)` pairs across 27 non-Auth APIs (`SYNO.API.Auth` excluded from arbitrary `call()`), and `client.call()` blocks unknown or mutating pairs regardless of `GET`/`POST`. However, read-only calls currently allow overriding `cgi_path` to arbitrary `.cgi` scripts and trigger `login()` before the allowlist check (`S-04`). |
| **1b. MCP Dual-Lock (`SYNO_MCP_ALLOW_WRITES=1` + `confirm_write=true`)** | **FAIL (`S-02`)** | `config.py:158-168` properly restricts `SYNO_MCP_ALLOW_WRITES` to process env (never `.env`), and `client.py:312` checks `self.config.allow_writes and confirm_write`. However, `mcp_server.py:88` uses `bool(arguments.get("confirm_write", False))`, allowing `"confirm_write": "false"` to evaluate to `True` when `SYNO_MCP_ALLOW_WRITES=1`. |
| **2a. Zero CWD `.env` Auto-Load in MCP** | **PASS** | `src/syno/cli.py:189-198` (`cmd_mcp`) explicitly sets `auto_load_cwd_env=False`, `load_env_file` (`config.py:66-88`) never mutates `os.environ` and strictly allowlists 7 non-policy `SYNO_*` connection keys. |
| **2b. Secret & Session Redaction (`_sid`, `SynoToken`, `Cookie`, `passwd`, `otp_code`)** | **FAIL (`S-03`, `S-04`, `S-09`)** | `redact_data` scrubs exact dict keys, but `redact_text` (`client.py:44-47, 92-98`) misses `Cookie` headers, JSON strings, quoted values (`passwd="..."`), and URL-encoded secrets; bare `urlopen` leaks `X-SYNO-TOKEN` across HTTP redirects (`S-04`); `cmd_mock_server` prints raw passwords (`S-09`). |
| **3. TLS Verification On by Default & URL/SSRF Guards** | **FAIL (`S-01`, `S-04`)** | HTTPS connections verify certificates by default (`ssl.create_default_context`), rejecting self-signed certs unless `--ca-bundle` or `--insecure-local` is set. However, `validate_base_url` accepts plaintext `http://` without `--insecure-local` (`S-01`), and `urlopen` follows cross-origin/downgrade redirects (`S-04`). |
| **4. BusyBox `ash` POSIX `sh` & PS 5.1/7 Snippet Compliance** | **PARTIAL (`S-07`, `S-08`)** | All 8 `.sh` scripts pass `sh -n` with `#!/bin/sh`, `set -eu`, explicit exit codes, and zero bashisms (`[[`, arrays, `pipefail`, `source`). Every `scripts/dsm/*/*.sh` has a valid `.meta.json`. Needs `/dev/sata*p*` partition exclusion and non-zero SMART failure exit handling (`S-07`), portable `curl` flags (`S-08`), and PS 5.1 TLS 1.2 + redirect hardening in `powershell.ps1` (`S-08`). |
| **5a. `UNKNOWN` Never Coerced to `HEALTHY` / `PASS`** | **FAIL (`S-05`)** | Checks 2–7 in `src/syno/audit.py` properly emit `UNKNOWN` on missing or permission-denied (`code 105`) telemetry, but check 1 (`dsm-info`, `audit.py:49-57`) coerces missing version and missing temperature telemetry (`{}`) into `PASS`. |
| **5b. AI-Human Parity Matrix** | **PASS** | `knowledge/parity-matrix.md` maps both MCP tools (`syno_search`, `syno_execute`) and all 5 skills (`syno-webapi`, `syno-storage-backup`, `syno-apps-containers`, `syno-ssh-tasks`, `syno-web-ui`) to human CLI scripts, snippets, and runbooks, verified by `tests/test_repo_structure.py`. |
| **6. Mock Simulator, Socket Lifecycle & Test Suite** | **PARTIAL (`S-06`)** | Real-TLS `MockSynologyServer` covers all 28 curated APIs and 7 operational scenarios (`healthy`, `degraded`, `backup-failed`, `security-gaps`, `otp-required`, `least-privilege`, `rate-limited`), and Windows `cp1252` MCP stdio safety (`ensure_ascii=True` + BOM stripping) is tested in CI. Fix `HTTPError` `ssl.SSLSocket` leak (`S-06`). |

---

## 5. Strengths & Verified-Clean Areas

- **Clean `.env` Isolation & Policy Flag Separation**: `src/syno/config.py:12-22, 66-88, 158-168` parses `.env` files with `utf-8-sig` without mutating `os.environ`, allowlists only connection parameters, and ensures security override flags (`SYNO_ALLOW_INSECURE_LOCAL`, `SYNO_MCP_ALLOW_WRITES`) can never be smuggled through a workspace `.env` file.
- **Windows `cp1252` & UTF-8 BOM Resilient MCP Stdio**: `src/syno/mcp_server.py:150-178` operates on binary `stdin.buffer`/`stdout.buffer`, strips leading UTF-8 BOM bytes, and serializes ASCII-safe JSON (`ensure_ascii=True`), preventing Windows `cp1252` encoding crashes.
- **Escaped Zero-JS HTML Audit Output**: `src/syno/audit.py:179-221` escapes all dynamic status, ID, title, detail, remediation, and target URL strings through `html.escape`, preventing stored XSS in exported audit dashboards.
- **Comprehensive 28-API Real-TLS Loopback Simulator**: `src/syno/mock_server.py` generates ephemeral SAN-valid X.509 certificates via `openssl` and exercises 2FA (`403`/`404`), least-privilege `105` denials, transient `429` rate limits, and stateful CRUD across all 28 cataloged `SYNO.*` APIs without external dependencies.

---

## 6. Prioritized Remediation Roadmap

### `P0` — Blockers Required Before `GO` Verdict
1. **Enforce `https://` by Default Across Config, Client & Snippets (`S-01`)**: Reject `http://` in `validate_base_url` (and snippets) unless `allow_insecure_local=True` on loopback/explicit LAN targets so credentials and OTP codes are never sent over cleartext HTTP by default.
2. **Enforce Strict Boolean/Type Validation in MCP Dispatcher (`S-02`)**: Replace `bool(arguments.get("confirm_write", False))` with strict `isinstance(..., bool)` validation, reject unknown arguments, catch `TypeError`/`ValueError` cleanly inside JSON-RPC error responses, and bound `in_stream` line length in `serve_stdio`.
3. **Fix `redact_text` for `Cookie` Headers, Quoted/JSON Secrets & URL-Encoded Values (`S-03`)**: Update `_SECRET_TEXT_RE` and `redact_text` to scrub `Cookie`/`Set-Cookie`/`Authorization` headers, quoted/JSON secret fields, and URL-encoded/short configured secrets; pass `self._known_secrets()` consistently into `SynologyApiError`.
4. **Disable HTTP Redirects/Env Proxies, Pre-Check Read-Only Allowlist Before Login & Lock Read-Only `cgi_path` (`S-04`)**: Use a custom `urllib` opener with `_NoRedirectHandler` and `ProxyHandler({})`, validate `(api, method)` read-only/dual-lock gating **before** `login()` (and skip `login()` for `SYNO.API.Info`), disallow `cgi_path` overrides in read-only mode, and filter reserved `params` keys case-insensitively.
5. **Eliminate `UNKNOWN -> PASS` Coercion in `src/syno/audit.py` (`S-05`)**: Report `UNKNOWN` on `dsm-info` when version or thermal fields are missing/non-numeric, and guard list elements with `isinstance(..., dict)`.

### `P1` — Reliability, Diagnostics & Portability Hardening
6. **Close `HTTPError` TLS Sockets (`S-06`)**: Add `try/finally: exc.close()` in `SynologyClient._raw_request`'s `except HTTPError` block and `Connection: close` in `MockSynologyServer`.
7. **Fix DSM SMART Partition Globbing & Task Scheduler Alert Exit Codes (`S-07`)**: Skip `/dev/sata*p[0-9]*` partition nodes, propagate genuine SMART health failure exit codes non-zero, and reject `MAX_LINES=0`.
8. **Harden `curl.sh`, `powershell.ps1` & CLI Mock/Audit Commands (`S-08`, `S-09`)**: Replace `--fail-with-body` with portable `curl` flags + timeouts, add PS 5.1 TLS 1.2 + `-MaximumRedirection 0` to `powershell.ps1`, restrict `cmd_mock_server` to loopback without printing plaintext passwords, and return non-zero from `cmd_audit` on `FAIL` checks.

### `P2` — Validator & CI Polish
9. **Tighten `validate_repo.py`, `template.meta.json` & CI Matrix (`S-10`, `S-11`)**: Align `DRY_RUN` type/default in `template.meta.json`, add companion `script_path`, repo-root link containment, code-fence stripping, bare `\r`, and `SYNO_*` secret checks to `tools/validate_repo.py`, and add `pwsh` + `-W error::ResourceWarning` checks to `.github/workflows/ci.yml`.
