# Synology DSM 7.x WebAPI Reference

**Verified against docs:** `2026-12-21` (`DSM 7.1`–`7.3` notes; confirm exact version support on target NAS via `SYNO.API.Info`).

## Discovery First (`query.cgi`)

Before calling any internal or versioned API, query the target NAS:

```text
GET https://<nas>:5001/webapi/query.cgi?api=SYNO.API.Info&version=1&method=query&query=all
```

Returns a map of `SYNO.*` API names to `{ path, minVersion, maxVersion }`.

## Authentication (`SYNO.API.Auth`, Official)

- Prefer `version=6` or `version=7` on DSM 7.x with `POST` form encoding (so passwords never appear in URL query logs).
- Parameters: `account`, `passwd`, `session`, `format=sid`, `enable_syno_token=yes`, optional `otp_code`.
- Response returns `data.sid` (pass as `_sid` query/form parameter) and `data.synotoken` (pass as `X-SYNO-TOKEN` HTTP header on DSM 7.x).
- Always close sessions with `method=logout` when finished.

## Official vs. Community-Observed APIs

- **Officially documented**: `SYNO.API.Info`, `SYNO.API.Auth`, `SYNO.FileStation.*`, `SYNO.DownloadStation.*`, `SYNO.SurveillanceStation.*`, `SYNO.Virtualization.*`.
- **Community-observed / undocumented** (subject to change across DSM updates): `SYNO.DSM.Info`, `SYNO.Core.*`, `SYNO.Storage.*`, `SYNO.Backup.*`, `SYNO.ActiveBackup.*`, `SYNO.DisasterRecovery.*`, `SYNO.Docker.*`.

## Why `(api, method)` Guarding Is Mandatory

DSM routes reads and writes through the same `/webapi/entry.cgi` path and frequently accepts `POST` for read-only methods. Blocking only HTTP `POST`/`PUT`/`DELETE` fails to protect Synology systems. `src/syno/catalog.py` defines an explicit `(api, method)` read-only allowlist enforced by `SynologyClient.call()`.
