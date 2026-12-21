#!/bin/sh
# Starter template for Synology DSM Task Scheduler / SSH scripts (BusyBox ash).
# Validate locally with: shellcheck -s sh <script>.sh
set -eu

DRY_RUN="${DRY_RUN:-0}"
case "$DRY_RUN" in
  0|1) ;;
  *)
    printf '%s\n' "ERROR: DRY_RUN must be 0 or 1." >&2
    exit 2
    ;;
esac

printf '%s\n' "template: ok (dry_run=${DRY_RUN})"
exit 0
