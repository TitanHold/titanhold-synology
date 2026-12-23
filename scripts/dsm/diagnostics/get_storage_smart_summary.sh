#!/bin/sh
# Collect read-only RAID (mdstat) and SMART drive health summary on DSM 7.x.
set -eu

has_fail=0
has_unknown=0

printf '%s\n' "=== Software RAID (/proc/mdstat) ==="
if [ -r /proc/mdstat ] && command -v cat >/dev/null 2>&1; then
  cat /proc/mdstat
  if command -v grep >/dev/null 2>&1; then
    if grep -E '\[[U_]*_[U_]*\]' /proc/mdstat >/dev/null 2>&1; then
      printf '%s\n' "FAIL: degraded RAID array detected in /proc/mdstat"
      has_fail=1
    fi
  else
    printf '%s\n' "UNKNOWN: grep not found on PATH"
    has_unknown=1
  fi
elif [ -r /proc/mdstat ]; then
  printf '%s\n' "UNKNOWN: cat not found on PATH"
  has_unknown=1
else
  printf '%s\n' "UNKNOWN: /proc/mdstat not readable"
  has_unknown=1
fi

printf '\n%s\n' "=== SMART Health Summary ==="
if ! command -v smartctl >/dev/null 2>&1; then
  printf '%s\n' "UNKNOWN: smartctl not found on PATH"
  has_unknown=1
else
  found_disk=0
  for dev in /dev/sata[0-9]* /dev/sd[a-z] /dev/nvme[0-9]n[0-9]; do
    [ -e "$dev" ] || continue
    case "$dev" in
      /dev/sata*p[0-9]*|/dev/sd[a-z][0-9]*|/dev/nvme[0-9]n[0-9]p[0-9]*)
        continue
        ;;
    esac
    found_disk=1
    printf '\n--- %s ---\n' "$dev"
    rc=0
    smart_out="$(smartctl -H "$dev" 2>&1)" || rc=$?
    printf '%s\n' "$smart_out"
    if [ "$rc" -ne 0 ]; then
      # smartctl bitmask: bits 2..7 (4|8|16|32|64|128 = 252) indicate disk/SMART/command failures
      if [ $((rc & 252)) -ne 0 ]; then
        printf '%s\n' "FAIL: smartctl reported failure bits (rc=${rc}) for ${dev}"
        has_fail=1
      else
        printf '%s\n' "UNKNOWN: smartctl could not inspect ${dev} (rc=${rc}; may require root)"
        has_unknown=1
      fi
    fi
  done

  if [ "$found_disk" -eq 0 ]; then
    printf '%s\n' "UNKNOWN: no matching block devices found"
    has_unknown=1
  fi
fi

if [ "$has_fail" -ne 0 ]; then
  exit 1
fi
if [ "$has_unknown" -ne 0 ]; then
  exit 3
fi
exit 0
