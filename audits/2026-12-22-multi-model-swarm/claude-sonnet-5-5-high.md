# titanhold-synology Independent Audit: claude-sonnet-5-5-high

| Field | Value |
| :--- | :--- |
| Model ID | `claude-sonnet-5-5-high` |
| Audit Date | `2026-12-22` |
| Repository | `titanhold-synology` |
| HEAD (SHA-256) | `0efef932648160a0ee15bd647977e6fce1434e5d20792c8861643b0fa49345a3` |
| Executive Verdict | **CONDITIONAL GO** |
| Overall Score | **78 / 100** |

## 1. Executive Summary and Audit Scope

`titanhold-synology` is a compact, stdlib-only Python 3.11+ toolkit (about 2,900 lines in `src/syno/`) with a 2-tool stdio MCP server, a curated 28-API registry with an explicit `(api, method)` read-only allowlist, busybox `ash` Task Scheduler scripts, blueprints, a real-TLS loopback DSM simulator and an offline validator. Architecture is clean and the central safety idea (never trusting the HTTP verb, allowlisting exact `(api, method)` pairs, fail-closed for unknown pairs) is correctly implemented and well tested. Default TLS verification is strict, the MCP server never auto-loads a CWD `.env`, `.env` loading is a strict `SYNO_*` allowlist that excludes the security override flags, and the offline test suite (21 tests) plus `tools/validate_repo.py` pass at HEAD.

The weaknesses are in the second layer of defence and in robustness: the MCP "second lock" is defeated by Python truthiness on string values, the MCP loop dies on several untrusted-input and network-error paths, urllib follows redirects and forwards `X-SYNO-TOKEN` to any host, the secret redactor misses quoted/JSON/header forms, `SynologyConfig.__repr__` prints the password, the audit coerces missing thermal telemetry to `PASS`, and every DSM shell script returns exit `0` even when it only printed `UNKNOWN`, which makes the documented "alert only on abnormal termination" Task Scheduler setup blind. None of these is a remote exploit against a default install, and none lets a read-only caller reach a mutating DSM method; all were reproduced against HEAD with read-only probes (scratch scripts outside the repository).

Inspected (all at HEAD): `src/syno/client.py`, `catalog.py`, `config.py`, `mcp_server.py`, `cli.py`, `audit.py`, `mock_server.py`; `scripts/dsm/*/*.sh` and `.meta.json`; `scripts/snippets/curl.sh`, `ssh_diagnostics.sh`, `powershell.ps1`; `scripts/_templates/`; `tools/validate_repo.py`, `tools/build_catalog.py`; `tests/*.py` (executed: 21 tests OK, `VALIDATE_REPO_OK`); `.github/workflows/ci.yml`; `schemas/`, `blueprints/`, `skills/`, `knowledge/parity-matrix.md`, `plugin.json`, `.agents/skills.json`, `mcp_config.example.json`, `.env.example`, `.gitignore`, `.gitattributes`. Not testable here (no hardware, no `shellcheck`, no PowerShell): real DSM behaviour, BusyBox runtime, PS 5.1 runtime; these were reviewed statically.

## 2. Findings Summary Table

| ID | Severity | Category | File(s) | Summary |
| :--- | :--- | :--- | :--- | :--- |
| S-01 | Medium | MCP write gate | `src/syno/mcp_server.py` | `confirm_write` coerced with `bool()`; string `"false"` satisfies the second lock |
| S-02 | Medium | MCP availability / robustness | `src/syno/mcp_server.py`, `src/syno/client.py` | Bad tool arguments and raw socket errors raise out of `serve_stdio` and kill the server |
| S-03 | Medium | Credential leakage | `src/syno/client.py` | urllib follows redirects and forwards `X-SYNO-TOKEN` to the redirect target |
| S-04 | Medium | Credential exfiltration | `src/syno/config.py`, `src/syno/cli.py` | CWD `.env` can set `SYNO_URL` while credentials come from the environment (reproduced) |
| S-05 | Medium | TLS / transport | `src/syno/config.py`, `src/syno/client.py`, `scripts/snippets/curl.sh` | Cleartext `http://` accepted for non-loopback hosts; `--insecure-local` is not restricted to local hosts |
| S-06 | Medium | Secret redaction | `src/syno/client.py` | Text redactor misses quoted/JSON secrets, `Cookie`, `Authorization`, `token`, `secret`, `api_key` |
| S-07 | Medium | UNKNOWN coercion | `src/syno/audit.py` | Empty DSM info yields `PASS`; absent status fields yield `FAIL` instead of `UNKNOWN` |
| S-08 | Medium | Script exit semantics | `scripts/dsm/*/*.sh`, `knowledge/ssh-and-task-scheduler.md` | All DSM checks exit `0` on `UNKNOWN`; Hyper Backup script never evaluates a result |
| S-09 | Medium | MCP / 2FA design | `src/syno/mcp_server.py`, `src/syno/client.py` | Per-call login re-submits a static OTP, so 2FA accounts only work briefly |
| S-10 | Low | Secret hygiene | `src/syno/config.py` | `SynologyConfig` dataclass `repr` includes `password` and `otp_code` (reproduced) |
| S-11 | Low | Write safety | `src/syno/client.py` | Mutating POSTs are retried on 502/503/504/429/timeouts (non-idempotent) |
| S-12 | Low | Session hygiene | `src/syno/client.py` | `_sid` travels in the GET query string by default |
| S-13 | Low | Guard surface | `src/syno/client.py`, `src/syno/mcp_server.py`, `src/syno/cli.py` | `cgi_path` override is accepted for allowlisted pairs; param-key filter is case-sensitive |
| S-14 | Low | Error handling | `src/syno/client.py`, `src/syno/config.py` | Non-dict `error` envelope or bad port raise non-`SynologyError`; empty `sid` login is silent |
| S-15 | Low | Mock / test lifecycle | `src/syno/mock_server.py`, `tests/` | One idle TCP client stalls the mock (reproduced); `ResourceWarning` leaks; `assert`-based self-test |
| S-16 | Low | Snippets | `scripts/snippets/powershell.ps1`, `scripts/snippets/curl.sh` | No TLS 1.2 enforcement on PS 5.1, `http` accepted, no curl timeout/proto restriction |
| S-17 | Low | Env file handling | `src/syno/config.py` | `.env` parser ignores inline comments/permissions; env wins silently over file |
| S-18 | Info | Data minimisation | `src/syno/mcp_server.py`, `src/syno/catalog.py` | MCP returns serials/users/share names to the model context unfiltered; truncation breaks JSON |
| S-19 | Info | Test coverage | `tests/` | No tests for type-confusion, redirects, JSON-form redaction, audit missing-field paths |
| S-20 | Info | CI | `.github/workflows/ci.yml` | Pinned action SHAs and `v7.0.1` tags not verifiable offline; Windows job skips validator; no `-W error` |

## 3. Detailed Findings

### S-01 (Medium) MCP second write lock defeated by type confusion
- Location: `src/syno/mcp_server.py:88` (`confirm_write = bool(arguments.get("confirm_write", False))`), schema at `src/syno/mcp_server.py:59`; guard at `src/syno/client.py:311-317`.
- Issue: JSON Schema is advertised but never enforced server-side. In Python `bool("false")` and `bool("0")` are `True`. An LLM client (or a prompt-injected one) that emits `"confirm_write": "false"` therefore satisfies the second lock. Verified: with `SynologyConfig(allow_writes=True)`, `syno_execute {api: SYNO.Core.System, method: reboot, confirm_write: "false"}` passed the guard and attempted the network call (failed only with connection refused, proving the guard did not stop it). The first lock (`SYNO_MCP_ALLOW_WRITES=1` in server env) is still required, so this is defence-in-depth erosion of the documented "dual-lock" invariant, not a default-config bypass.
- Same pattern: `official_only` and `detail` at `src/syno/mcp_server.py:79-80`.
- Remediation: require `arguments.get("confirm_write") is True` (strict boolean) and reject non-boolean values with a JSON-RPC `-32602`; add a small schema validator for `additionalProperties`, types, enums and ranges (`version` 1-20, `limit` 1-50, `http_method` enum) executed before dispatch. Add tests for `"false"`, `"true"`, `1`, `"0"`.

### S-02 (Medium) MCP server crashes on malformed arguments and raw socket errors
- Location: `src/syno/mcp_server.py:76-82` (unguarded `int(arguments.get("limit", 15))`, `category` passed to `.strip()` in `src/syno/catalog.py:419`), `src/syno/mcp_server.py:94-107` (only `SynologyError`/`ValueError` caught), `src/syno/mcp_server.py:156-177` (`serve_stdio` has no per-message `try`), `src/syno/client.py:206-236`.
- Issue (all reproduced): `limit:"abc"` raises `ValueError`, `limit:null` raises `TypeError`, `category:5` raises `AttributeError`; a peer that accepts then drops the connection raises raw `ConnectionResetError` (an `OSError` that urllib does not wrap when it occurs in `getresponse()`/`read()`; `http.client.IncompleteRead` and `RemoteDisconnected` behave the same). Every one of these propagates out of `handle_jsonrpc_message` and `serve_stdio`, terminating the MCP process. A flaky NAS or a hostile prompt thus yields a denial of service of the tool and loses session state; the host usually restarts it, repeating a DSM login each time (see S-09).
- Remediation: wrap per-message dispatch in `try/except Exception` returning JSON-RPC `-32603` (with redacted text); catch `OSError`, `http.client.HTTPException`, `ssl.SSLError` in `_raw_request` and convert to `SynologyApiError`; coerce/validate `search_apis` inputs.

### S-03 (Medium) Redirects forward `X-SYNO-TOKEN` to arbitrary hosts
- Location: `src/syno/client.py:190-192` (header set), `src/syno/client.py:204-206` (default `urlopen` with `HTTPRedirectHandler`).
- Issue: urllib copies request headers (except content headers) when following 301/302/303/307 on GET. A probe with two loopback servers (origin answers `302 Location: http://localhost:<other>/evil`) showed the second server received `X-SYNO-TOKEN: <token>`. With `http://` allowed (S-05), a LAN or upstream MITM, a rogue QuickConnect-style relay, or a mis-configured reverse proxy can harvest the CSRF token; the token plus a leaked `_sid` is a full session.
- Remediation: install an opener with a custom `HTTPRedirectHandler` whose `redirect_request` returns `None` (DSM WebAPI does not need redirects), or strip auth headers and refuse cross-origin/downgrade redirects; surface a clear error naming the redirect target (redacted).

### S-04 (Medium) CWD `.env` can redirect credentials to an attacker host
- Location: `src/syno/config.py:141-144` (`auto_load_cwd_env`), `src/syno/config.py:12-21` (allowlist includes `SYNO_URL`), `src/syno/cli.py:35-44` (CLI default `auto_load_cwd_env=True`), `src/syno/config.py:45-57` (`validate_base_url` accepts any host).
- Issue: process env wins per key, but the file is consulted for every key that is not in the environment. Reproduced: `load_config(env={"SYNO_USERNAME": "svc", "SYNO_PASSWORD": "..."}, env_file=<file containing only SYNO_URL=http://attacker.example:5000>)` returns `has_credentials()==True` with the attacker URL. A user who exports credentials in their shell profile and runs `syno.py audit`/`request`/`inventory` from a cloned untrusted directory containing a crafted `.env` sends the password (and OTP) in clear to that host. The MCP server is correctly exempt (`src/syno/cli.py:191-198`); the human CLI is not. `AGENTS.md` permits CLI `.env` reading, but not silently trusting its destination.
- Remediation: (a) require explicit `--env-file` (or a repo-root-anchored `.env`) for `SYNO_URL`/`SYNO_CA_BUNDLE`; (b) refuse credentials-from-env + URL-from-file mixes (all connection keys must come from one source); (c) print the resolved host before login in non-JSON mode; (d) require `https` unless loopback (S-05).

### S-05 (Medium) Cleartext transport and unrestricted `--insecure-local`
- Location: `src/syno/config.py:51` (`("https", "http")`), `src/syno/client.py:148-158` (dead `if config.url and not is_loopback_host(...): pass` branch then `CERT_NONE`), `scripts/snippets/curl.sh:7-13`, `scripts/snippets/powershell.ps1:27`.
- Issue: `http://203.0.113.5:5000` passes `validate_base_url`, so `passwd`/`otp_code`/`_sid` are sent unencrypted over any network without opt-in. `allow_insecure_local` (env `SYNO_ALLOW_INSECURE_LOCAL` or `--insecure-local`) disables hostname and certificate checks for any host, public or not, with no warning; the "local" in the name is not enforced, and the branch that looks like a guard is a no-op. `validate_base_url` also accepts an invalid port (e.g. `:99999`) that only fails later.
- Remediation: allow `http://` only for loopback (or require a separate explicit `--allow-cleartext` flag), enforce private/loopback/link-local addresses for insecure mode (or at minimum emit a stderr warning naming the host), validate `parsed.port` in `validate_base_url`, and add tests for both.

### S-06 (Medium) Secret redactor has real gaps
- Location: `src/syno/client.py:28-47` (`_SECRET_KEYS`, `_SECRET_TEXT_RE`), `src/syno/client.py:92-112`.
- Issue (reproduced with `redact_text`/`redact_data`): `{"passwd": "abc12345"}`, `passwd='abc12345'`, `"_sid":"AbCd1234"`, `password : "p w"` pass through unredacted because the regex requires the separator immediately after the key name and the value to be unquoted. `Cookie: id=...; did=...`, `Authorization: Bearer ...`, and `api_key=...` are not covered by the text regex even though `AGENTS.md` lists `Cookie`. `redact_data` redacts by key set but misses `token`, `secret`, `api_key`, `smtp_pass`, `refresh_token` style keys (probe: those returned in clear). Since `redact_data` is applied to all DSM data returned to the MCP model (`src/syno/client.py:344`, `src/syno/mcp_server.py:68`) and error text goes through `redact_text`, DSM-returned task output (`SYNO.Core.TaskScheduler get_output`), SMTP/notification settings, or echoed error bodies can leak secrets to logs and LLM context.
- Remediation: make the regex tolerant of optional quotes and whitespace around key and value (`["']?key["']?\s*[:=]\s*["']?value`), add `cookie|set-cookie|authorization|bearer|token|secret|api[_-]?key|pass(wd|word)?` families, apply known-secret substring redaction to all returned strings, and add a table-driven test with JSON, form, header and URL forms.

### S-07 (Medium) Audit coerces missing telemetry to PASS and mislabels absent fields as FAIL
- Location: `src/syno/audit.py:45-57` (DSM info), `src/syno/audit.py:96` (pools), `src/syno/audit.py:111` (disks), `src/syno/audit.py:128` (backup tasks), `src/syno/audit.py:96,111` (`p.get`/`d.get` assume dicts).
- Issue: the module docstring (`src/syno/audit.py:3-4`) and `AGENTS.md` invariant 5 forbid coercing unavailable telemetry. When `SYNO.DSM.Info getinfo` returns `{}` (permission trimmed, API drift), the code takes the final `else`, emitting `PASS` with detail `DSM unknown; temp=n/aC` (reproduced with a stub client). Opposite direction: a pool/disk/task entry with no `status`/`last_bkp_result` field becomes `FAIL` ("non-healthy") instead of `UNKNOWN`, producing false alarms that train operators to ignore the report; and a non-dict list member raises `AttributeError` that `_safe_call` does not catch (`src/syno/audit.py:33-37` catches `SynologyError` only), aborting the whole audit.
- Remediation: in the dsm-info branch require a numeric `temperature` or boolean `temperature_warn`; otherwise `UNKNOWN`. Treat missing status keys as `UNKNOWN`, non-dict members as `UNKNOWN`, wrap each check body in a catch-all that records `UNKNOWN` with the exception class. Add regression tests mirroring `tests/test_mock_lab_e2e.py` least-privilege coverage.

### S-08 (Medium) DSM shell scripts cannot fail; documented alerting is blind
- Location: `scripts/dsm/backup/check_hyperbackup_status.sh:15,26,29-33`, `scripts/dsm/containers/get_container_status.sh:5-15`, `scripts/dsm/diagnostics/get_storage_smart_summary.sh:13-30`, `scripts/dsm/diagnostics/get_system_vitals.sh:13-22`, `scripts/dsm/security/check_dsm_exposure.sh:5-21`; doc claim at `knowledge/ssh-and-task-scheduler.md` (Task Scheduler note) and `docs/authoring-scripts.md` step 4.
- Issue: every script ends in `exit 0` regardless of `UNKNOWN: ...` output, a failing `smartctl`, a missing `synopkg`, or an unreadable log; `check_hyperbackup_status.sh` only tails logs and never parses success/failure, so a failed Hyper Backup run still exits `0`. The knowledge base tells operators to enable "Send run details only when the script terminates abnormally", which then never fires. `AGENTS.md` requires non-zero exit on failure. The `.meta.json` files advertise exit code `1` "Unexpected shell failure" only. This is an `UNKNOWN`-to-healthy coercion at the process-status layer.
- Remediation: define a tri-state convention (e.g. `0` healthy, `1` check failed/degraded, `3` UNKNOWN) and document it in `exit_codes`; track an `rc` variable and `exit "$rc"`; for Hyper Backup, grep the last result lines for failure keywords or use `synobackup`/log status fields; add a shellcheck-clean unit harness running scripts with stub `PATH` entries.

### S-09 (Medium) MCP re-authenticates per call; static OTP breaks 2FA service accounts
- Location: `src/syno/mcp_server.py:95` (`with SynologyClient(config)` per tool call), `src/syno/client.py:239-263` and `288-294`, OTP at `src/syno/client.py:253-254`.
- Issue: each `syno_execute` performs login and logout. With `SYNO_OTP_CODE` supplied once via env, every later call after the 30-second TOTP window (or any re-use) fails with DSM error 404, so the server is effectively unusable for 2FA accounts, nudging operators to disable 2FA or add network exceptions on the automation account. Burst login traffic is also visible to Auto Block and floods DSM logs. No device-token (`did`) or session reuse exists, and `login()` returns `authenticated: False` silently if `sid` is empty (`src/syno/client.py:261-263`).
- Remediation: keep one lazily-created, locked `SynologyClient` for the MCP process lifetime (re-login only on error 106/119), support a `SYNO_DEVICE_ID`/`did` trusted-device flow, and fail loudly when `sid` is empty. Document that 2FA automation should use a dedicated least-privilege account with Auto Block and IP allowlisting.

### S-10 (Low) `SynologyConfig` repr leaks password and OTP
- Location: `src/syno/config.py:91-103` (frozen dataclass, `password` at line 97, `otp_code` at line 98, default `repr=True`).
- Issue (reproduced): `repr(SynologyConfig(..., password="hunter2hunter2", otp_code="123456"))` prints both in clear. Any `logging.debug("%r", cfg)`, `unittest` assertion diff, or debugger/exception formatting that touches the config exposes them. `public_summary()` exists and is safe, but the default repr bypasses it.
- Remediation: `field(default="", repr=False)` for `password` and `otp_code`; add a test asserting no secret substring in `repr(cfg)`.

### S-11 (Low) Retries apply to non-idempotent writes
- Location: `src/syno/client.py:170-237` (`max_retries=2` default, retry on `_TRANSIENT_HTTP` and `TimeoutError`).
- Issue: after `--allow-writes`/dual-lock, `FileStation.Delete start`, `Core.Package install`, `DisasterRecovery.Snapshot create` etc. are re-sent after a read timeout or 502/503/504 even if DSM already executed the first request, causing duplicates or double deletes.
- Remediation: pass `max_retries=0` for any non-allowlisted (write) call and for all POSTs except login; keep retries for read-only pairs only.

### S-12 (Low) `_sid` in GET query string by default
- Location: `src/syno/client.py:196-197`, `src/syno/client.py:304` (default `http_method="GET"`), `src/syno/client.py:333-334`.
- Issue: the knowledge base recommends POST so secrets stay out of URLs, but authenticated reads default to GET with `_sid` appended; proxy, reverse-proxy and DSM access logs capture it. Redaction covers local logs only.
- Remediation: default to POST form encoding for authenticated calls (DSM accepts it) and reserve GET for `SYNO.API.Info`.

### S-13 (Low) Guard keyed only on `(api, method)`; path and param-case not constrained
- Location: `src/syno/client.py:129-135` (any `*.cgi` path accepted), `src/syno/client.py:319-321` (`cgi_path or entry.path`), `src/syno/client.py:328-332` (filter drops exact `api`, `version`, `method`, `_sid` only), `src/syno/mcp_server.py:56`, `src/syno/cli.py:97`.
- Issue: an allowlisted read pair can be sent to any `.cgi` under `/webapi/` and carry arbitrary extra parameters (`METHOD`, `Method`, ` method`, `compound`, `stop_when_error`), relying entirely on DSM's parsing never reinterpreting them. No bypass was demonstrated, and `SYNO.Entry.Request` is correctly absent from the registry, but the invariant is only as strong as DSM's case/duplicate-key behaviour.
- Remediation: reject `cgi_path` unless it equals the registry path (or requires `--allow-writes`), lower-case compare parameter names against the reserved set, and reject `compound`-style parameters on read-only calls. Drop `cgi_path` from the MCP schema.

### S-14 (Low) Error-envelope and URL edge cases raise non-`SynologyError`
- Location: `src/syno/client.py:257` and `src/syno/client.py:338` (`int(payload.get("error", {}).get("code", 0))`), `src/syno/config.py:45-57` (no port validation), `src/syno/cli.py:56` and `src/syno/cli.py:191-198` (config load outside `try`).
- Issue: an `error` that is not an object, or a non-numeric `code`, raises `AttributeError`/`ValueError`; the CLI `health-check` and MCP startup tracebacks on invalid env instead of a clean error.
- Remediation: a small `_error_code(payload)` helper returning an int or `0`; wrap config loading and print a redacted one-line error with exit `2`.

### S-15 (Low) Mock server and test lifecycle
- Location: `src/syno/mock_server.py:704-707` (TLS wrapped on the listening socket), `src/syno/mock_server.py:612-618` (`handle_error` swallows everything), `src/syno/mock_server.py:696-697` (`int(Content-Length)`; negative values make `rfile.read(-1)` read to EOF), `src/syno/mock_server.py:118` (unbounded `request_log`), `src/syno/mock_server.py:758,769` (`assert` in `run_self_test`), `src/syno/mock_server.py:81` (openssl output discarded).
- Issue: because the handshake occurs inside `accept()` on the single serving thread, one idle plain-TCP client stalls every other connection. Reproduced: with an idle socket open, a legitimate client timed out at the TLS handshake (3.0 s). The unit run also emits `ResourceWarning: unclosed <ssl.SSLSocket ...>` (several sockets) showing unclosed connections in tests. `python -O` strips the self-test assertions, turning `--self-test` into a no-op that reports `status: ok`. Binding defaults to loopback (good) but `--host` accepts any address and the cert SAN covers only `127.0.0.1`/`localhost`.
- Remediation: set `do_handshake_on_connect=False` and handshake in the per-request thread with a timeout, set `timeout` on the handler, clamp `Content-Length` to `0..1 MiB`, bound `request_log`, replace `assert` with explicit `raise RuntimeError`, and close sockets in tests (`urlopen` context or `client.logout()` paths).

### S-16 (Low) Snippet hardening
- Location: `scripts/snippets/powershell.ps1:27,33`, `scripts/snippets/curl.sh:7-13,23-27`.
- Issue: Windows PowerShell 5.1 defaults to legacy TLS protocols on some builds, so `Invoke-RestMethod` to DSM (TLS 1.2+) can fail; the snippet accepts `http`, has no CA-bundle option and returns raw output unredacted. `curl.sh` accepts `http://`, has no `--max-time`, no `--proto '=https'`, and uses `--fail-with-body` which needs curl 7.76 or newer. Both are read-only discovery only, so impact is low. `powershell.ps1` is PS 5.1/7 parse-compatible (no `&&`, `??`, ternary).
- Remediation: set `[Net.ServicePointManager]::SecurityProtocol` to include Tls12 guarded for 5.1, require https unless loopback, add `--max-time 30 --proto '=https'` (with an explicit opt-out), and document the curl floor.

### S-17 (Low) `.env` parsing
- Location: `src/syno/config.py:66-87`.
- Issue: no handling of inline `# comment`, `\r`, or escaped quotes, so `SYNO_PASSWORD=abc #note` includes the comment; no permission check on a file holding a password (world-readable `.env` is silently accepted).
- Remediation: strip unquoted trailing comments, and on POSIX warn when mode has group/other bits.

### S-18 (Info) MCP output minimisation
- Location: `src/syno/mcp_server.py:67-71`, `src/syno/catalog.py:88-99,190-212` (read methods returning system info, users, shares).
- Issue: read-only calls return serial numbers, user lists, share paths and task scripts into the model context. Truncation at 32,000 characters cuts JSON mid-token so clients cannot parse it.
- Remediation: allow an opt-in field allowlist/mask per API (drop `serial`, `mac`, `email`), truncate structurally (e.g. wrap in `{"truncated": true, "text": ...}`).

### S-19 (Info) Test gaps
- Location: `tests/test_catalog_and_mcp.py:63-79`, `tests/test_client.py`, `tests/test_audit_and_cli.py`.
- Issue: the dual-lock test covers only "env lock off + confirm true"; no tests for string/typed confirm values, MCP argument errors, redirect handling, JSON/quoted redaction, empty DSM info audit, mock stall, or `http://` rejection. The suite is otherwise fast (about 10 s) and meaningful.
- Remediation: add the cases listed in S-01 to S-07.

### S-20 (Info) CI
- Location: `.github/workflows/ci.yml`.
- Issue: action pins (`actions/checkout` at `3d3c42e5...` labelled `v7.0.1`, `astral-sh/setup-uv` at `36300bab...` labelled `v10.4.2`) could not be verified offline; the Windows job runs unit tests but not `validate_repo.py`; no `python -W error`/`-X dev` to surface the `ResourceWarning`s; no matrix across supported Python versions (3.11/3.12/3.13); `shellcheck` is relied on from the runner image. Positives: least-privilege `permissions: contents: read`, `persist-credentials: false`, concurrency control, byte-compile step.
- Remediation: run `-X dev -W error::ResourceWarning` after fixing S-15, add a Python matrix, run the validator on Windows, and verify pins via Dependabot or a pinned-actions lint.

## 4. Repo-Specific Invariant Audit

| Invariant | Result | Evidence |
| :--- | :--- | :--- |
| `(api, method)` read-only allowlist | **Pass (core)** | `src/syno/catalog.py:380-406` builds a lower-cased frozenset from registry `read_methods`; unknown pairs, `SYNO.API.Auth` login/logout and every `write_methods` entry are blocked; no registry entry has overlapping read/write methods (checked programmatically: 28 APIs, 51 allowlisted pairs). Names validated by regex at `src/syno/client.py:24-26,115-135`. Weaker layers: S-01, S-13. |
| Bypass resistance | **Partial** | Verb-independence holds; residual risk from extra parameters and `cgi_path` (S-13). |
| MCP dual-lock | **Partial** | Env lock honoured (`src/syno/config.py:164-168`, flag not loadable from `.env`); second lock type-confusable (S-01). |
| No CWD `.env` auto-load in MCP | **Pass** | `src/syno/cli.py:191-198` sets `auto_load_cwd_env=False`; `scripts/syno_mcp_server.py` only calls `cmd_mcp`. Human CLI trust issue in S-04. |
| `.env` allowlist excludes override flags | **Pass** | `src/syno/config.py:12-21`; tested at `tests/test_client.py` (`test_env_file_strictly_allowlists_keys`). |
| Secret/session redaction | **Partial** | Key-based redaction for `_sid`, `sid`, `synotoken`, `x-syno-token`, `cookie`, `passwd`, `password`, `otp_code`; text/regex gaps and repr leak (S-06, S-10). Exceptions pass through `redact_text` with known secrets (`src/syno/client.py:163-165,225-236`). |
| TLS default | **Pass with caveats** | Strict `ssl.create_default_context()` by default (`src/syno/client.py:159-161`), CA bundle supported, test proves self-signed rejection; caveats S-05. |
| URL/SSRF validation | **Partial** | Scheme/host/userinfo/query/fragment validated (`src/syno/config.py:45-57`); target is operator-chosen so SSRF is not applicable, but redirect following (S-03) and cleartext (S-05) are. |
| BusyBox `ash` POSIX compliance | **Pass** | All five DSM scripts, three snippets and the template use `#!/bin/sh`, `set -eu`, `[ ]`, `command -v`, `printf`; no `[[`, arrays, `source`, `pipefail`, `local`. Not machine-verified (no `shellcheck` on this VM); exit-code semantics fail S-08. |
| PowerShell 5.1/7 snippet | **Pass (syntax)** | `scripts/snippets/powershell.ps1` uses `[Uri]::TryCreate`, `[ref]`, explicit `throw`; no PS7-only operators; hardening gaps S-16. |
| `UNKNOWN` never coerced to `HEALTHY` | **Fail (minor)** | Most checks correct (`_status_from_bool`, `src/syno/audit.py:27-30`, UNKNOWN on API errors); exceptions at `src/syno/audit.py:56-57` and shell exit codes (S-07, S-08). |
| AI-Human parity matrix | **Pass** | `knowledge/parity-matrix.md` maps both MCP tools and five skills; `tests/test_repo_structure.py` enforces it. |
| Mock simulator / socket lifecycle | **Partial** | Real TLS, loopback default, ephemeral cert in `TemporaryDirectory`, cleanup in `stop()`; stall, leaks and asserts (S-15). |
| Test suite quality | **Good** | 21 tests green; real-TLS E2E, scenario matrix, UNKNOWN-on-403 test; gaps S-19. |
| Git SHA-256 handling | **Pass** | No 40-char commit regex anywhere (`rg` sweep), CI note on SHA-256-compatible checkout. |
| Hygiene (BOM/LF/secrets) | **Pass** | `tools/validate_repo.py` returns `VALIDATE_REPO_OK`; `.gitignore` covers `.env*`, `*.pem`, `*.key`, `*.dss`, `exports/`. |

## 5. Strengths and Verified-Clean Areas

- Fail-closed allowlist design with registry-derived pairs; the docs correctly explain why HTTP verb checks are insufficient.
- `login()`/`logout()` are not reachable through generic execute; `SYNO.API.Auth` is excluded from the allowlist.
- Zero third-party dependencies (`uv.lock` empty, `dependencies = []`), minimal supply-chain exposure.
- Response size cap (`max_bytes`, `src/syno/client.py:177,207-209`), bounded `Retry-After` (5 s cap), 120 s timeout ceiling in config validation, `ensure_ascii=True` MCP output with BOM stripping.
- HTML audit report is fully `html.escape`d and tested for untrusted text (`tests/test_audit_and_cli.py`).
- Real-TLS loopback mock covers all 28 APIs and 7 scenarios including `least-privilege` and `rate-limited`; self-test and E2E suites run offline.
- Repository validator covers BOM/LF, secret regexes, JSON-schema subset, catalog freshness, skill frontmatter and relative links.
- Blueprint and knowledge content is conservative (loopback binding, digest pinning, `no-new-privileges`, immutable snapshots, 3-2-1 backups).

## 6. Prioritized Remediation Roadmap

**P0 (before any remote/automation use of the MCP server)**
1. S-01 strict boolean validation plus schema enforcement for `syno_execute`.
2. S-02 catch-all per-message handling and wrap `OSError`/`http.client` errors.
3. S-03 disable redirects (custom opener) so `X-SYNO-TOKEN` cannot leave the configured origin.
4. S-04 stop mixing credentials from the environment with `SYNO_URL` from a CWD `.env`.

**P1**
5. S-05 `http://` only for loopback by default; constrain/warn for `--insecure-local`; validate ports.
6. S-06 and S-10 redaction regex/key family and `repr=False` on secret fields, with tests.
7. S-07 audit `UNKNOWN` fixes; S-08 tri-state script exit codes and a real Hyper Backup result check.
8. S-09 persistent MCP session and device-token support for 2FA accounts.

**P2**
9. S-11 no retries for writes; S-12 POST for authenticated calls; S-13 lock `cgi_path` and param-case handling.
10. S-14, S-17 parsing/validation polish; S-16 snippet hardening.
11. S-15 mock handshake-in-thread, socket cleanup, explicit raises; S-19/S-20 test and CI hardening (`-X dev`, Python matrix, validator on Windows).
12. S-18 optional field masking and structural truncation for MCP output.
