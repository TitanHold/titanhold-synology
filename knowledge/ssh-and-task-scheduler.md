# SSH & Task Scheduler (BusyBox `ash`)

Synology DSM's default `/bin/sh` is **BusyBox `ash`**, not GNU Bash. Always write scripts with `#!/bin/sh`, test with `shellcheck -s sh`, and avoid Bashisms:

- No `[[ ... ]]` (use `[ ... ]`)
- No Bash arrays (`arr=(...)`)
- No `source file` (use `. file`)
- No `set -o pipefail` (use `set -eu`)
- Quote all variable expansions and check command availability with `command -v <tool> >/dev/null 2>&1`

## Useful Read-Only DSM CLI Commands

- `cat /etc.defaults/VERSION` — DSM version & build metadata
- `cat /proc/mdstat` — software RAID status
- `smartctl -H /dev/sata1` — drive SMART health (may require `root`)
- `synopkg status <PkgId>` — Package Center package status
- `docker ps -a` — Container Manager status (when installed; may require `root`)
- `ss -tln` / `netstat -tln` — listening TCP sockets

## Task Scheduler Notes

- Prefer dedicated scripts under `scripts/dsm/` paired with `.meta.json`.
- Enable "Send run details only when the script terminates abnormally" and exit explicitly (`exit 0` vs non-zero).
- Never print secrets in Task Scheduler scripts; `SYNO.Core.TaskScheduler.get_output` can return script stdout/stderr into API responses, logs, or LLM context.
