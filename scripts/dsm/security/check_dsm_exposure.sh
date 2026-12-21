#!/bin/sh
# Inspect listening TCP ports and basic SSH/DSM exposure on DSM 7.x (read-only).
set -eu

printf '%s\n' "=== Listening TCP Sockets ==="
if command -v ss >/dev/null 2>&1; then
  ss -tln 2>/dev/null || printf '%s\n' "UNKNOWN: ss failed"
elif command -v netstat >/dev/null 2>&1; then
  netstat -tln 2>/dev/null || printf '%s\n' "UNKNOWN: netstat failed"
else
  printf '%s\n' "UNKNOWN: neither ss nor netstat available"
fi

printf '\n%s\n' "=== SSH Daemon Key Directives ==="
if [ -r /etc/ssh/sshd_config ]; then
  grep -Ei '^(Port|PermitRootLogin|PasswordAuthentication|PubkeyAuthentication)[[:space:]]+' /etc/ssh/sshd_config || true
else
  printf '%s\n' "UNKNOWN: /etc/ssh/sshd_config not readable"
fi

exit 0
