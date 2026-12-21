# Testing Without Live Synology Hardware

Unlike UniFi Network Application, Synology DSM is not distributed as a lightweight unprivileged OCI container suitable for standard CI runners. Instead, `titanhold-synology` ships a **real-TLS loopback Mock DSM 7.x server** (`src/syno/mock_server.py` / `scripts/syno_mock_server.py`).

## What It Verifies

- Generates an ephemeral self-signed X.509 certificate for `127.0.0.1` using `openssl`.
- Confirms **strict default TLS rejects** the self-signed cert unless `--ca-bundle` (or explicit `--insecure-local`) is passed.
- Simulates `SYNO.API.Info`, `SYNO.API.Auth` (valid creds, invalid creds `400`, OTP required `403`/`404`, `_sid` + `SynoToken` check `119`/`105`), storage/SMART, packages, shares, Hyper Backup, snapshots, and containers.
- Verifies `(api, method)` read-only blocking and dual-lock write gating end-to-end.

## Manual Interactive Run

```sh
uv run --offline python scripts/syno_mock_server.py --port 5443
```

Prints `{ "url": "https://127.0.0.1:5443", "ca_bundle": "<temp-pem-path>" }`. Automated E2E tests live in `tests/test_mock_lab_e2e.py`.
