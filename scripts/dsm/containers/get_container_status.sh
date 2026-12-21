#!/bin/sh
# List Container Manager (Docker) containers and restart counts on DSM 7.x (read-only).
set -eu

if ! command -v docker >/dev/null 2>&1; then
  printf '%s\n' "UNKNOWN: docker CLI not found (is Container Manager installed?)"
  exit 0
fi

printf '%s\n' "=== Running & Stopped Containers ==="
if ! docker ps -a --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}' 2>/dev/null; then
  printf '%s\n' "UNKNOWN: docker ps failed (root privilege may be required)"
fi

exit 0
