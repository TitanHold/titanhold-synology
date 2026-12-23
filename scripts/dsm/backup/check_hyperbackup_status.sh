#!/bin/sh
# Inspect Hyper Backup package state and recent log lines on DSM 7.x (read-only).
set -eu

MAX_LINES="${MAX_LINES:-40}"
case "$MAX_LINES" in
  ''|*[!0-9]*|0)
    printf '%s\n' "ERROR: MAX_LINES must be a positive integer (>= 1)." >&2
    exit 2
    ;;
esac
if [ "$MAX_LINES" -lt 1 ]; then
  printf '%s\n' "ERROR: MAX_LINES must be a positive integer (>= 1)." >&2
  exit 2
fi

has_fail=0
has_unknown=0

printf '%s\n' "=== Hyper Backup Package State ==="
if command -v synopkg >/dev/null 2>&1; then
  pkg_rc=0
  pkg_out="$(synopkg status HyperBackup 2>&1)" || pkg_rc=$?
  printf '%s\n' "$pkg_out"
  if [ "$pkg_rc" -ne 0 ]; then
    pkg_lower="$(printf '%s' "$pkg_out" | tr '[:upper:]' '[:lower:]')"
    case "$pkg_lower" in
      *stopped*|*stop*|*broken*|*error*|*"not installed"*)
        printf '%s\n' "FAIL: HyperBackup package is not running (rc=${pkg_rc})"
        has_fail=1
        ;;
      *)
        printf '%s\n' "UNKNOWN: synopkg status unavailable (rc=${pkg_rc})"
        has_unknown=1
        ;;
    esac
  fi
else
  printf '%s\n' "UNKNOWN: synopkg not found"
  has_unknown=1
fi

printf '\n%s\n' "=== Recent Hyper Backup Logs ==="
found_log=0
for logfile in /var/log/synolog/synobackup.log /var/packages/HyperBackup/var/log/*.log; do
  [ -r "$logfile" ] || continue
  found_log=1
  printf '\n--- %s (last %s lines) ---\n' "$logfile" "$MAX_LINES"
  log_rc=0
  tail_out="$(tail -n "$MAX_LINES" "$logfile" 2>/dev/null)" || log_rc=$?
  if [ "$log_rc" -ne 0 ]; then
    printf '%s\n' "UNKNOWN: unable to read log"
    has_unknown=1
  else
    printf '%s\n' "$tail_out"
    if printf '%s\n' "$tail_out" | grep -Eiq '(failed to backup|backup task .* failed|backup failed|integrity check failed|exception occurred|partially finished|suspended|error:|\[err\])'; then
      printf '%s\n' "FAIL: Hyper Backup failure indicator detected in ${logfile}"
      has_fail=1
    fi
  fi
done

if [ "$found_log" -eq 0 ]; then
  printf '%s\n' "UNKNOWN: no readable Hyper Backup logs found (may require root)"
  has_unknown=1
fi

if [ "$has_fail" -ne 0 ]; then
  exit 1
fi
if [ "$has_unknown" -ne 0 ]; then
  exit 3
fi
exit 0
