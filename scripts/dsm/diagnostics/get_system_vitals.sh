#!/bin/sh
# Collect read-only Synology DSM system vitals (BusyBox ash compatible).
set -eu

printf '%s\n' "=== DSM System Vitals ==="
if [ -r /etc.defaults/VERSION ]; then
  grep -E '^(majorversion|minorversion|buildnumber|smallfixnumber|productversion)=' /etc.defaults/VERSION || true
else
  printf '%s\n' "WARN: /etc.defaults/VERSION not readable"
fi

printf '\n%s\n' "=== Host & Uptime ==="
hostname 2>/dev/null || printf '%s\n' "UNKNOWN hostname"
uptime 2>/dev/null || printf '%s\n' "UNKNOWN uptime"

printf '\n%s\n' "=== Memory (free -m) ==="
free -m 2>/dev/null || printf '%s\n' "UNKNOWN memory"

printf '\n%s\n' "=== Mounted Volumes (df -h) ==="
df -h / /volume* 2>/dev/null || df -h 2>/dev/null || printf '%s\n' "UNKNOWN df"

exit 0
