# Authoring DSM Task Scheduler & SSH Scripts

1. Copy `scripts/_templates/template.sh` and `scripts/_templates/template.meta.json` to `scripts/dsm/<category>/<snake_name>.sh` and `<snake_name>.meta.json`.
2. Write strict POSIX `sh` compatible with Synology BusyBox `ash`:
   - Start with `#!/bin/sh` and `set -eu`.
   - Avoid `[[ ... ]]`, Bash arrays, `source`, and `set -o pipefail`.
   - Exit explicitly with `exit 0` (success) or non-zero (`exit 1`, `exit 2`, ...).
   - Report unavailable commands/sensors as `UNKNOWN`, never pretending they succeeded cleanly as healthy.
3. Validate locally:
   ```sh
   shellcheck -s sh scripts/dsm/<category>/<snake_name>.sh
   uv run --offline python tools/build_catalog.py
   uv run --offline python tools/validate_repo.py
   ```
4. Paste into **Control Panel > Task Scheduler** (prefer `read_only_user` when root is not required) and verify exit code `0`.
