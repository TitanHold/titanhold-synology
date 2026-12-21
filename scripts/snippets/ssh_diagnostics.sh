#!/bin/sh
# Read-only SSH diagnostic snippet for Synology DSM 7.x (BusyBox ash safe).
# Usage: ssh user@nas 'sh -s' < scripts/snippets/ssh_diagnostics.sh
set -eu

printf '%s\n' "=== Identity & DSM Release ==="
uname -a
if [ -r /etc.defaults/VERSION ]; then
  grep -E '^(productversion|buildnumber|smallfixnumber)=' /etc.defaults/VERSION || true
fi

printf '\n%s\n' "=== Uptime & Load ==="
uptime 2>/dev/null || true

printf '\n%s\n' "=== RAID State ==="
if [ -r /proc/mdstat ]; then
  cat /proc/mdstat
fi

printf '\n%s\n' "=== Volume Space ==="
df -h /volume* 2>/dev/null || df -h

exit 0
