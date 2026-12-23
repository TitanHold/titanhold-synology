#!/bin/sh
# Collect read-only Synology DSM system vitals (BusyBox ash compatible).
set -eu

has_unknown=0

printf '%s\n' "=== DSM System Vitals ==="
if [ -r /etc.defaults/VERSION ]; then
  grep -E '^(majorversion|minorversion|buildnumber|smallfixnumber|productversion)=' /etc.defaults/VERSION || has_unknown=1
else
  printf '%s\n' "UNKNOWN: /etc.defaults/VERSION not readable"
  has_unknown=1
fi

printf '\n%s\n' "=== Host & Uptime ==="
if ! hostname 2>/dev/null; then
  printf '%s\n' "UNKNOWN: hostname unavailable"
  has_unknown=1
fi
if ! uptime 2>/dev/null; then
  printf '%s\n' "UNKNOWN: uptime unavailable"
  has_unknown=1
fi

printf '\n%s\n' "=== Memory (free -m) ==="
if ! free -m 2>/dev/null; then
  printf '%s\n' "UNKNOWN: free -m unavailable"
  has_unknown=1
fi

printf '\n%s\n' "=== Mounted Volumes (df -h) ==="
if ! df -h / /volume* 2>/dev/null; then
  if ! df -h 2>/dev/null; then
    printf '%s\n' "UNKNOWN: df unavailable"
    has_unknown=1
  fi
fi

if [ "$has_unknown" -ne 0 ]; then
  exit 3
fi
exit 0
