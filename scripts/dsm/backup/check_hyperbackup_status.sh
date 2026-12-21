#!/bin/sh
# Inspect Hyper Backup package state and recent log lines on DSM 7.x (read-only).
set -eu

MAX_LINES="${MAX_LINES:-40}"
case "$MAX_LINES" in
  ''|*[!0-9]*)
    printf '%s\n' "ERROR: MAX_LINES must be a positive integer." >&2
    exit 2
    ;;
esac

printf '%s\n' "=== Hyper Backup Package State ==="
if command -v synopkg >/dev/null 2>&1; then
  synopkg status HyperBackup 2>/dev/null || printf '%s\n' "UNKNOWN: synopkg status unavailable"
else
  printf '%s\n' "UNKNOWN: synopkg not found"
fi

printf '\n%s\n' "=== Recent Hyper Backup Logs ==="
found_log=0
for logfile in /var/log/synolog/synobackup.log /var/packages/HyperBackup/var/log/*.log; do
  [ -r "$logfile" ] || continue
  found_log=1
  printf '\n--- %s (last %s lines) ---\n' "$logfile" "$MAX_LINES"
  tail -n "$MAX_LINES" "$logfile" 2>/dev/null || printf '%s\n' "UNKNOWN: unable to read log"
done

if [ "$found_log" -eq 0 ]; then
  printf '%s\n' "UNKNOWN: no readable Hyper Backup logs found (may require root)"
fi

exit 0
