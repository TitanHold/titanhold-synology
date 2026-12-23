#!/bin/sh
# Inspect listening TCP ports and basic SSH/DSM exposure on DSM 7.x (read-only).
set -eu

has_fail=0
has_unknown=0

printf '%s\n' "=== Listening TCP Sockets ==="
if command -v ss >/dev/null 2>&1; then
  if ! ss -tln 2>/dev/null; then
    printf '%s\n' "UNKNOWN: ss failed"
    has_unknown=1
  fi
elif command -v netstat >/dev/null 2>&1; then
  if ! netstat -tln 2>/dev/null; then
    printf '%s\n' "UNKNOWN: netstat failed"
    has_unknown=1
  fi
else
  printf '%s\n' "UNKNOWN: neither ss nor netstat available"
  has_unknown=1
fi

printf '\n%s\n' "=== SSH Daemon Key Directives ==="
if [ -r /etc/ssh/sshd_config ]; then
  grep -Ei '^(Port|PermitRootLogin|PasswordAuthentication|PubkeyAuthentication)[[:space:]]+' /etc/ssh/sshd_config || true
  if grep -Eiq '^PermitRootLogin[[:space:]]+yes([[:space:]]|$)' /etc/ssh/sshd_config; then
    printf '%s\n' "FAIL: PermitRootLogin yes is enabled in /etc/ssh/sshd_config"
    has_fail=1
  fi
else
  printf '%s\n' "UNKNOWN: /etc/ssh/sshd_config not readable"
  has_unknown=1
fi

if [ "$has_fail" -ne 0 ]; then
  exit 1
fi
if [ "$has_unknown" -ne 0 ]; then
  exit 3
fi
exit 0
