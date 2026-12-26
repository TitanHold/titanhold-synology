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
_root_login_checked=0
if command -v sshd >/dev/null 2>&1; then
  _sshd_effective="$(sshd -T 2>/dev/null || true)"
  if [ -n "$_sshd_effective" ]; then
    _root_login_checked=1
    printf '%s\n' "$_sshd_effective" | grep -Ei '^(port|permitrootlogin|passwordauthentication|pubkeyauthentication)[[:space:]]+' || true
    if printf '%s\n' "$_sshd_effective" | grep -Eiq '^permitrootlogin[[:space:]]+yes$'; then
      printf '%s\n' "FAIL: PermitRootLogin yes is enabled (effective sshd -T config)"
      has_fail=1
    fi
  fi
fi

if [ "$_root_login_checked" -eq 0 ]; then
  if [ -r /etc/ssh/sshd_config ]; then
    # Print key directives from main config and readable drop-ins for visibility
    grep -Ei '^[[:space:]]*(Port|PermitRootLogin|PasswordAuthentication|PubkeyAuthentication)([[:space:]]+|[[:space:]]*=[[:space:]]*)' /etc/ssh/sshd_config || true
    for _dropin in /etc/ssh/sshd_config.d/*.conf; do
      [ -r "$_dropin" ] || continue
      grep -Ei '^[[:space:]]*(Port|PermitRootLogin|PasswordAuthentication|PubkeyAuthentication)([[:space:]]+|[[:space:]]*=[[:space:]]*)' "$_dropin" || true
    done
    # OpenSSH first-match-wins evaluation before the first Match block (including drop-ins)
    _first_root="$(
      awk '
        {
          line = $0
          sub(/\r$/, "", line)
          if (line ~ /^[[:space:]]*(#|$)/) next
          low = tolower(line)
          if (low ~ /^[[:space:]]*match([[:space:]]|$)/) exit
          if (low ~ /^[[:space:]]*permitrootlogin([[:space:]]+|[[:space:]]*=[[:space:]]*)/) {
            sub(/^[[:space:]]*permitrootlogin([[:space:]]+|[[:space:]]*=[[:space:]]*)/, "", low)
            sub(/[[:space:]#].*$/, "", low)
            print low
            exit
          }
        }
      ' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null || true
    )"
    if [ "$_first_root" = "yes" ]; then
      printf '%s\n' "FAIL: PermitRootLogin yes is enabled in sshd config"
      has_fail=1
    fi
  else
    printf '%s\n' "UNKNOWN: /etc/ssh/sshd_config not readable"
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
