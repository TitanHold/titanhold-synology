# Cross-Model Audit Synthesis — `titanhold-synology`

## 1. Header Metadata

| Field | Value |
| :--- | :--- |
| **Audit Date** | `2026-12-22` |
| **Synthesis Verified** | `2026-12-23` |
| **Repository** | `adpaolucci/titanhold-synology` |
| **Audited `HEAD` (SHA-256)** | `0efef932648160a0ee15bd647977e6fce1434e5d20792c8861643b0fa49345a3` |
| **Last Commit** | `0efef93` (`Merge pull request #1 from adpaolucci/fix/syno-mcp-allow-writes-env`) |
| **Participating Models** | 5 of 6 completed (`claude-sonnet-5-5-high`, `gemini-4-carbon-high`, `gemini-4-hydrogen-xhigh`, `gemini-4-neon-xhigh`, `gemini-helium-xhigh`); 1 pending due to Claude 5-hour third-party quota (`claude-opus-5-5-high`) |
| **Aggregate Consensus Verdict** | **NO-GO** for production / write-enabled MCP or untrusted networks (3 `NO-GO`, 2 `CONDITIONAL GO`; score range `64–78`, mean `70.8/100`) |
| **Baseline Verification** | `tools/validate_repo.py`: `VALIDATE_REPO_OK`; `unittest`: `21/21 OK` (`9.403s`, emitting `ResourceWarning: unclosed <ssl.SSLSocket>` in `test_mock_simulation.py`). Static `ash`/PS review only (`shellcheck`/`pwsh` unavailable on Linux VM). |

> **Quota Coverage Note:** `claude-opus-5-5-high` is **pending** on `titanhold-synology` because the Claude 5-hour third-party quota was exhausted before it wrote any reports. `claude-sonnet-5-5-high` completed its full audit prior to quota exhaustion (`CONDITIONAL GO`, `78/100`, 20 findings).

---

## 2. Verdict & Score Comparison Matrix

| Model ID | Status | Report File | Verdict | Score | C / H / M / L / I | Total |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `claude-opus-5-5-high` | Pending (quota) | — | — | — | — | — |
| `claude-sonnet-5-5-high` | Complete | `claude-sonnet-5-5-high.md` | `CONDITIONAL GO` | `78/100` | `0 / 0 / 9 / 8 / 3` | `20` |
| `gemini-4-carbon-high` | Complete | `gemini-4-carbon-high.md` | `NO-GO` | `72/100` | `0 / 4 / 5 / 2 / 0` | `11` |
| `gemini-4-hydrogen-xhigh` | Complete | `gemini-4-hydrogen-xhigh.md` | `CONDITIONAL GO` | `74/100` | `0 / 3 / 3 / 2 / 0` | `8` |
| `gemini-4-neon-xhigh` | Complete | `gemini-4-neon-xhigh.md` | `NO-GO` | `64/100` | `1 / 4 / 5 / 2 / 0` | `12` |
| `gemini-helium-xhigh` | Complete | `gemini-helium-xhigh.md` | `NO-GO` *(loopback read-only usable)* | `66/100` | `0 / 2 / 5 / 4 / 1` | `12` |

---

## 3. High-Confidence Consensus Findings (2+ Models, Source-Verified)

Every finding below achieved **5/5** (unanimous) or strong multi-model consensus and was directly verified/reproduced against `HEAD`.

1. **MCP dual-lock write guard defeated by Python `bool()` coercion (`"false"` / `"0"` -> `True`)** — **5/5 models** (`sonnet-5-5` `S-01` M; `carbon-4` `S-02` H; `hydrogen-4` `S-01` H; `neon-4` `S-01` C; `helium` `S-01` H)
   - **Verified source**: `src/syno/mcp_server.py:88` (same pattern at lines `79-80`).
   - **Reproduced**: With `SynologyConfig(url="", allow_writes=True)`, `syno_execute` with `api="SYNO.Core.System", method="reboot", confirm_write="false"` bypassed `SynologyReadOnlyError` and attempted dispatch (`"SYNO_URL is not configured."`).
2. **Bare `urllib.request.urlopen` follows 3xx redirects (leaking `X-SYNO-TOKEN` / downgrading TLS) & inherits ambient env proxies** — **5/5 models** (`sonnet-5-5` `S-03` M; `carbon-4` `S-04` H; `hydrogen-4` `S-02` H; `neon-4` `S-02` H; `helium` `S-02` H)
   - **Verified source**: `src/syno/client.py:190-192,204-206`.
   - **Confirmation**: No custom `_NoRedirectHandler` or `ProxyHandler({})` is installed; redirects preserve `X-SYNO-TOKEN` across hosts and allow `https:// -> http://` downgrades.
3. **Cleartext `http://` accepted for any remote host without `--insecure-local` (plus unrestricted `--insecure-local`)** — **5/5 models** (`sonnet-5-5` `S-05` M; `carbon-4` `S-01` H; `hydrogen-4` `S-02` H; `neon-4` `S-03` H; `helium` `S-03` M)
   - **Verified source**: `src/syno/config.py:45-57`, `src/syno/client.py:148-161`, `scripts/snippets/curl.sh:7-13`, `scripts/snippets/powershell.ps1:27`.
   - **Reproduced**: `validate_base_url("http://198.51.100.10:5000")` returns the URL without error; `login()` transmits `passwd` and `otp_code` over plaintext HTTP.
4. **Secret redaction gaps (`Cookie`, `Set-Cookie`, `Authorization`, `did`, quoted/JSON values, URL-encoded secrets, `SynologyConfig.__repr__`, and `_sid` in `GET` query string)** — **5/5 models** (`sonnet-5-5` `S-06`/`S-10`/`S-12` M/L/L; `carbon-4` `S-03` H; `hydrogen-4` `S-05` M; `neon-4` `S-05` H; `helium` `S-06` M)
   - **Verified source**: `src/syno/client.py:44-47,92-112,196-197,304,333-334`, `src/syno/config.py:91-103`.
   - **Reproduced**: `repr(cfg)` exposes `password` and `otp_code`; `redact_text` returned `"Cookie: id=MY_SID_TOKEN; did=MY_DID"`, `'{"sid": "MY_SID_TOKEN", "passwd": "secret123"}'`, `'passwd="secret123"'`, and URL-encoded `"p%26w%3Dsecret"` completely unredacted.
5. **`UNKNOWN` coerced to `PASS` on empty/partial `SYNO.DSM.Info` response in `src/syno/audit.py`** — **5/5 models** (`sonnet-5-5` `S-07` M; `carbon-4` `S-05` M; `hydrogen-4` `S-06` M; `neon-4` `S-06` M; `helium` `S-05` M)
   - **Verified source**: `src/syno/audit.py:45-58` (also bool trap `isinstance(temp, (int, float))` at line `54`, and non-dict list entries at lines `96,111,128,145`).
   - **Reproduced**: Stubbing `SYNO.DSM.Info` to return `{}` yields `id='dsm-info', status='PASS', detail='DSM unknown; temp=n/aC'`, directly violating `AGENTS.md` Invariant 5.
6. **Arbitrary `cgi_path` override in read-only mode & case-sensitive reserved parameter filter** — **5/5 models** (`sonnet-5-5` `S-13` L; `carbon-4` `S-04` H; `hydrogen-4` `S-03` H; `neon-4` `S-04` H; `helium` `S-07` M)
   - **Verified source**: `src/syno/client.py:129-135,319-332`, `src/syno/mcp_server.py:56,91,100`.
   - **Confirmation**: Caller-supplied `cgi_path` overrides cataloged `entry.path` even when `allow_writes=False`; reserved key filter checks exact `("api", "version", "method", "_sid")` case-sensitively.
7. **MCP server crash vectors (`limit="abc"`, `category=5`, `version=[]`), unenforced `additionalProperties: false`, & unbounded stdin line read** — **5/5 models** (`sonnet-5-5` `S-02` M; `carbon-4` `S-02` H; `hydrogen-4` `S-01` H; `neon-4` `S-07` M; `helium` `S-04` M)
   - **Verified source**: `src/syno/mcp_server.py:76-107,156`.
   - **Reproduced**: `syno_search` with `limit="abc"` raises uncaught `ValueError`, killing `serve_stdio`.
8. **`ssl.SSLSocket` leak (`ResourceWarning`) & accept-thread blocking TLS handshake** — **5/5 models** (`sonnet-5-5` `S-15` L; `carbon-4` `S-06` M; `hydrogen-4` `S-04` M; `neon-4` `S-09` M; `helium` `S-08` L)
   - **Verified source**: `src/syno/client.py:215-228` (`except HTTPError` never calls `exc.close()`), `src/syno/mock_server.py:707` (`server.socket = ctx.wrap_socket(...)`).
   - **Reproduced**: Live `unittest` run emitted `ResourceWarning: unclosed <ssl.SSLSocket ...>` warnings during `test_mock_simulation.py`.
9. **Non-idempotent `POST` mutations (and `login`) retried on `TimeoutError` / `429` / `502`–`504`** — **4/5 models** (`sonnet-5-5` `S-11` L; `hydrogen-4` `S-08` L; `neon-4` `S-08` M; plus `carbon-4` notes `429`/`5xx` retries in `S-06`)
   - **Verified source**: `src/syno/client.py:203-236,336`.
10. **Snippet hardening gaps (`curl.sh` `--fail-with-body` / `http://` / no timeout; `powershell.ps1` PS 5.1 TLS 1.2 / `-MaximumRedirection 0` / URL & share-path checks)** — **5/5 models** (`sonnet-5-5` `S-16` L; `carbon-4` `S-08` M; `hydrogen-4` `S-07` L; `neon-4` `S-10` M; `helium` `S-09` L)
    - **Verified source**: `scripts/snippets/curl.sh:23,26`, `scripts/snippets/powershell.ps1:9-54`.
11. **Pre-allowlist NAS `login()` burns single-use TOTP codes & hits Auto Block before policy checks** — **3/5 models** (`carbon-4` `S-04` H; `helium` `S-04` M; `sonnet-5-5` `S-09` M notes per-call login/static OTP breakage)
    - **Verified source**: `src/syno/mcp_server.py:95-104`, `src/syno/client.py:288-294`.
12. **DSM `ash` script bugs: `/dev/sata[0-9]*` matches partition nodes; `MAX_LINES=0` accepted** — **4/5 models** (`carbon-4` `S-07` M; `neon-4` `S-11` L; `helium` `S-10` L; `sonnet-5-5` `S-08` M covers exit codes across all 5 scripts)
    - **Verified source**: `scripts/dsm/diagnostics/get_storage_smart_summary.sh:19-30`, `scripts/dsm/backup/check_hyperbackup_status.sh:6-11`.
13. **`cmd_mock_server` prints plaintext password/OTP & accepts non-loopback `--host`** — **3/5 models** (`carbon-4` `S-09` M; `neon-4` `S-09` M; `helium` `S-12` I)
    - **Verified source**: `src/syno/cli.py:204,217-227`.
14. **`tools/validate_repo.py` gaps (fenced code blocks, root-escape link check, `script_path` stem check, secret regexes)** — **3/5 models** (`carbon-4` `S-10` L; `neon-4` `S-12` L; `helium` `S-11` L).

---

## 4. High-Value Unique Catches (Spot-Checked Against Source)

- **`claude-sonnet-5-5-high` `S-04` (Medium) — CWD `.env` can redirect process-env credentials to an attacker host**:
  - **Verified source**: `src/syno/config.py:12-21,141-144`, `src/syno/cli.py:35-44`. While MCP is properly exempt (`auto_load_cwd_env=False`), human CLIs auto-load CWD `.env` where `SYNO_URL` can be supplied alongside shell-exported `SYNO_USERNAME`/`SYNO_PASSWORD`.
- **`claude-sonnet-5-5-high` `S-08` (Medium) — Every DSM `ash` script exits `0` on `UNKNOWN` or failed Hyper Backup runs**:
  - **Verified source**: `scripts/dsm/diagnostics/get_storage_smart_summary.sh:23,30` (and companion scripts). Makes DSM Task Scheduler's *"Send run details only when the script terminates abnormally"* alert blind.
- **`claude-sonnet-5-5-high` `S-09` (Medium) — Per-call login + static `SYNO_OTP_CODE` breaks 2FA MCP service accounts after 30s**:
  - **Verified source**: `src/syno/mcp_server.py:95`, `src/syno/client.py:253-263`. Also silent `authenticated: False` if `sid` is empty.
- **`gemini-4-neon-xhigh` `S-03` (High, second half) — CRLF (`\r\n`) accepted by `validate_base_url`**:
  - **Verified source & reproduced**: `validate_base_url("https://nas.local:5001/a\r\nb")` returned `'https://nas.local:5001/a\r\nb'` without raising because Python 3.12 `urlparse` strips `\r`/`\n`/`\t`.
- **`gemini-4-carbon-high` `S-10` (Low) — `template.meta.json` type/default mismatch**:
  - **Verified source**: `scripts/_templates/template.meta.json:18-20` declares `"type": "boolean"` with string `"default": "0"`.
- **`gemini-4-carbon-high` `S-11` (Low) & `claude-sonnet-5-5-high` `S-20` (Info) — CI gaps**:
  - **Verified source**: `.github/workflows/ci.yml:85-106` runs `powershell` (5.1) only (omits `pwsh`), skips `validate_repo.py` on Windows, and runs `unittest` without `-W error::ResourceWarning`.
- **`claude-sonnet-5-5-high` `S-15` (Low) — `assert`-based `run_self_test()` becomes a no-op under `python -O`**:
  - **Verified source**: `src/syno/mock_server.py:758,769`.
- **`gemini-4-carbon-high` `S-09` (Medium) — `cmd_audit` always exits `0` even when `FAIL > 0`**.
- **`gemini-4-hydrogen-xhigh` `S-06` (Medium) — HTML audit output lacks `<meta http-equiv="Content-Security-Policy">`**.
- **`gemini-helium-xhigh` `S-10` (Low) — `get_container_status.sh` comment promises restart counts omitted by `--format`**.
- **`gemini-helium-xhigh` `S-12` (Info) — `SYNO.Core.TaskScheduler.get_output` in read-only allowlist can return script secrets to LLM context**.
- **`claude-sonnet-5-5-high` `S-18` (Info) — MCP 32k-char truncation cuts JSON mid-token** (unlike `titanhold-unifi`'s binary-search valid-JSON truncation).

---

## 5. Notable Divergences & Verified Corrections

- **Verdict split (`NO-GO` vs `CONDITIONAL GO`)**: `carbon-4`, `neon-4`, and `helium` issued `NO-GO` because `bool("false") == True` breaks the MCP dual-lock, cleartext `http://` + redirects leak credentials/tokens, `redact_text` misses `Cookie`/JSON secrets, and `audit.py` violates `UNKNOWN != HEALTHY`. `sonnet-5-5` (`CONDITIONAL GO`, `78/100`) and `hydrogen-4` (`CONDITIONAL GO`, `74/100`) noted that the first lock (`SYNO_MCP_ALLOW_WRITES=1`, off by default and excluded from `.env`) still protects default read-only deployments — making `NO-GO` the safer consensus gate for any production or write-enabled MCP use.
- **Severity spread on `bool("false")`**: `neon-4` rated it `Critical` (single-model `Critical`), three models rated it `High`, and `sonnet-5-5` rated it `Medium` (explicitly noting the env-var first lock remains intact).
- **Test count mismatch in `gemini-4-hydrogen-xhigh` (`S-04` invariant table)**: Line `128` wrote "All 15 tests in `tests/`" — ground truth verified on disk and by `unittest` is **`21` tests** (`test_audit_and_cli.py`: 2, `test_catalog_and_mcp.py`: 4, `test_client.py`: 6, `test_mock_lab_e2e.py`: 3, `test_mock_simulation.py`: 3, `test_repo_structure.py`: 3).
- **False-alarm check**: `gemini-helium-xhigh.md` contained 4 literal backticked references to the `file` URI scheme describing validator behavior, **not** actual URLs or Markdown links; `tools/validate_repo.py` passes cleanly (`VALIDATE_REPO_OK`).

---

## 6. Unified Prioritized Remediation Backlog

### `P0` — Blockers (Must Fix Before Production or Write-Enabled MCP Use)
1. **Strict boolean & JSON-schema validation in MCP dispatcher** (`src/syno/mcp_server.py:76-107,156`): Require `type(v) is bool` for `confirm_write`/`official_only`/`detail`, strict `int` (non-`bool`) for `limit`/`version`, reject unknown args (`additionalProperties: false`), wrap per-message dispatch in `try/except Exception` returning redacted JSON-RPC errors, and cap stdin line length.
2. **Disable HTTP redirects & ambient proxies; pre-check read-only allowlist before `login()`** (`src/syno/client.py:190-236,288-336`, `src/syno/mcp_server.py:95-104`): Use `build_opener(ProxyHandler({}), HTTPSHandler(...), _NoRedirectHandler())`, validate `(api, method)` / dual-lock before authenticating (and skip login for `SYNO.API.Info`), lock `cgi_path` to cataloged `entry.path` in read-only mode, and filter reserved param keys case-insensitively.
3. **Enforce `https://` by default, reject CRLF/invalid ports & restrict `--insecure-local`** (`src/syno/config.py:45-57`, `src/syno/client.py:148-161`, `scripts/snippets/{curl.sh,powershell.ps1}`): Permit `http://` only for loopback or explicit opt-in; reject ASCII control chars/whitespace and validate `parsed.port`; restrict `--insecure-local` to loopback/private LAN (or require explicit override with warning).
4. **Close all secret-redaction leaks** (`src/syno/client.py:44-47,86-112`, `src/syno/config.py:91-103`): Add `field(default="", repr=False)` on `password`/`otp_code`; expand `_SECRET_TEXT_RE` for `Cookie`/`Set-Cookie`/`Authorization`/`did`, quoted/JSON fields, and URL-encoded/short configured secrets sorted longest-first; thread `_known_secrets()` into `SynologyApiError` and `redact_data()`.
5. **Prevent CWD `.env` URL hijacking in human CLI** (`src/syno/config.py:141-144`, `src/syno/cli.py:35-44`): Refuse mixing credentials from process env with `SYNO_URL`/`SYNO_CA_BUNDLE` from CWD `.env` (require explicit `--env-file` or matching source).

### `P1` — Invariant, Lifecycle & Monitoring Fixes
6. **Eliminate `UNKNOWN -> PASS` coercion in `audit.py` and add HTML CSP** (`src/syno/audit.py:45-58,96-149,179-221`): Return `UNKNOWN` on empty/incomplete `dsm-info`, reject `bool` for `temperature`, treat missing item status fields as `UNKNOWN` rather than `FAIL`, guard non-dict list entries, and add a `default-src 'none'` CSP `<meta>` tag.
7. **Fix `HTTPError` `ssl.SSLSocket` leak & `MockSynologyServer` TLS wrapping** (`src/syno/client.py:215-228`, `src/syno/mock_server.py:704-712,758-769`): Close `exc` in `finally`, catch `HTTPException`/`OSError`, wrap accepted sockets per thread in `MockSynologyServer`, bound `Content-Length`/`request_log`, replace `assert` with explicit `raise` in `run_self_test()`, and restrict `cmd_mock_server` to loopback without printing plaintext passwords.
8. **Stop retrying non-idempotent `POST` mutations and `login()`** (`src/syno/client.py:203-236,336`); default authenticated calls to `POST` form bodies rather than `GET` query-string `_sid`.
9. **Fix DSM `ash` alert semantics & device globs**: Define tri-state exit codes (`0` healthy, `1` degraded/failed, `3` `UNKNOWN`) across `scripts/dsm/*/*.sh`, parse real Hyper Backup results, filter `/dev/sata*p[0-9]*` partitions, propagate `smartctl` failure bits non-zero, and reject `MAX_LINES=0`.
10. **Support persistent MCP session / trusted-device `did` for 2FA accounts** (`src/syno/mcp_server.py:95`, `src/syno/client.py:253-263`), failing loudly if `sid` is empty.

### `P2` — Portability, Tooling, Tests & CI Polish
11. **Harden snippets**: Replace `--fail-with-body` (curl >= 7.76) with portable flags + `--max-time` in `curl.sh`; add `SystemDefault`-safe PS 5.1 TLS 1.2+, `-MaximumRedirection 0`, UserInfo/query guards, and segment-level `Confirm-SynoSharePath` in `powershell.ps1`.
12. **CLI/template/validator polish**: Add `--fail-on` to `cmd_audit`; fix `template.meta.json` `DRY_RUN` type/default; error on missing explicit `--env-file` (add `--no-env-file`); parse inline `.env` comments and warn on loose permissions; fix `cmd_inventory` table omitting `storage`; align `get_container_status.sh` comment; add structural MCP truncation and optional sensitive-field masking; note `TaskScheduler.get_output` exposure.
13. **Expand validator, tests & CI**: Add MCP zero-CWD-`.env`, `confirm_write` type-confusion, redirect-trap, JSON/quoted redaction, and empty-`dsm-info` tests; tighten `tools/validate_repo.py` (code-fence stripping, root-escape link containment, companion `script_path` equality, bare `\r`, `SYNO_*` secret regexes, `default`-type check); add `pwsh`, Windows validator, and `-W error::ResourceWarning` to `.github/workflows/ci.yml`.
