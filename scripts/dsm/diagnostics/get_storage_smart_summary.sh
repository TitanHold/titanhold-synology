#!/bin/sh
# Collect read-only RAID (mdstat) and SMART drive health summary on DSM 7.x.
set -eu

printf '%s\n' "=== Software RAID (/proc/mdstat) ==="
if [ -r /proc/mdstat ]; then
  cat /proc/mdstat
else
  printf '%s\n' "UNKNOWN: /proc/mdstat not readable"
fi

printf '\n%s\n' "=== SMART Health Summary ==="
if ! command -v smartctl >/dev/null 2>&1; then
  printf '%s\n' "UNKNOWN: smartctl not found on PATH"
  exit 0
fi

found_disk=0
for dev in /dev/sata[0-9]* /dev/sd[a-z] /dev/nvme[0-9]n[0-9]; do
  [ -e "$dev" ] || continue
  found_disk=1
  printf '\n--- %s ---\n' "$dev"
  smartctl -H "$dev" 2>/dev/null || printf '%s\n' "UNKNOWN: smartctl failed (may require root)"
done

if [ "$found_disk" -eq 0 ]; then
  printf '%s\n' "UNKNOWN: no matching block devices found"
fi

exit 0
