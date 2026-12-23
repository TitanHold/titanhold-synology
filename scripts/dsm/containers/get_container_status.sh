#!/bin/sh
# List Container Manager (Docker) containers and status on DSM 7.x (read-only).
set -eu

if ! command -v docker >/dev/null 2>&1; then
  printf '%s\n' "UNKNOWN: docker CLI not found (is Container Manager installed?)"
  exit 3
fi

printf '%s\n' "=== Running & Stopped Containers ==="
ps_rc=0
ps_out="$(docker ps -a --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}' 2>/dev/null)" || ps_rc=$?
if [ "$ps_rc" -ne 0 ]; then
  printf '%s\n' "UNKNOWN: docker ps failed (root privilege may be required)"
  exit 3
fi

printf '%s\n' "$ps_out"
if printf '%s\n' "$ps_out" | grep -Eq '\(unhealthy\)|Exited \([1-9][0-9]*\)'; then
  printf '%s\n' "FAIL: one or more containers are unhealthy or exited non-zero"
  exit 1
fi

exit 0
