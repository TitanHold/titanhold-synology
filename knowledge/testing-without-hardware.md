# Testing Without Live Synology Hardware

Unlike UniFi Network Application, Synology DSM is not distributed as a lightweight unprivileged OCI container suitable for standard CI runners. Instead, `titanhold-synology` ships a **full stateful real-TLS loopback Mock DSM 7.x simulator** (`src/syno/mock_server.py` / `scripts/syno_mock_server.py`) covering **all 28 curated `SYNO.*` APIs** and **7 simulation scenarios**.

## Built-In Scenarios (`--scenario`)

| Scenario | Simulated Behavior |
| --- | --- |
| `healthy` *(default)* | Normal DS923+ DSM 7.2.2, all storage/SMART/backup/snapshot/security checks `PASS` |
| `degraded` | Degraded SHR pool, SMART warning disk (`sata2`), elevated chassis temperature (`68°C`) |
| `backup-failed` | Failed Hyper Backup task & unlocked (non-immutable) snapshots |
| `security-gaps` | Auto Block, DSM Firewall, and DoS protection disabled |
| `otp-required` | Enforces 2FA (`403` missing OTP, `404` wrong OTP, accepts `123456`) |
| `least-privilege` | Returns DSM error `105` on Security/Storage/User/TaskScheduler APIs (verifies `UNKNOWN` preservation) |
| `rate-limited` | Returns HTTP `429` once per API call with `Retry-After: 0` (verifies retry recovery) |

## Quick Self-Test (Offline, CI-Enforced)

```sh
uv run --offline python scripts/syno_mock_server.py --self-test
```

## Interactive Live Dummy API

Start a persistent loopback HTTPS dummy NAS and export its ephemeral TLS certificate:

```sh
uv run --offline python scripts/syno_mock_server.py --port 5443 --scenario degraded --cert-out exports/mock-dsm.pem
```

Then in a second terminal, drive any CLI script, `curl.sh`, or the MCP server against it:

```sh
export SYNO_URL=https://127.0.0.1:5443
export SYNO_USERNAME=mock-admin
export SYNO_PASSWORD=mock-pass-1234
export SYNO_CA_BUNDLE=exports/mock-dsm.pem

uv run --offline python scripts/syno_health_check.py --online
uv run --offline python scripts/syno_inventory.py --format table
uv run --offline python scripts/syno_audit.py --html-out exports/mock-audit.html
sh scripts/snippets/curl.sh
```

Automated end-to-end tests live in `tests/test_mock_lab_e2e.py` and `tests/test_mock_simulation.py`.
