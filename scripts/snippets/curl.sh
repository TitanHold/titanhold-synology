#!/bin/sh
# POSIX sh curl helpers for Synology DSM 7.x WebAPI.
# Credentials come from environment variables; TLS stays verified unless SYNO_CA_BUNDLE is set.
set -eu

SYNO_URL="${SYNO_URL:?Set SYNO_URL (e.g. https://nas.local:5001)}"
case "$SYNO_URL" in
  *[![:print:]]*|*[[:space:]]*)
    printf '%s\n' "ERROR: SYNO_URL must not contain control characters or whitespace" >&2
    exit 2
    ;;
  https://*) ;;
  *)
    printf '%s\n' "ERROR: SYNO_URL must start with https://" >&2
    exit 2
    ;;
esac
SYNO_URL="${SYNO_URL%/}"
case "$SYNO_URL" in
  *\?*|*\#*|*\\*)
    printf '%s\n' "ERROR: SYNO_URL must not contain query strings, fragments, or backslashes" >&2
    exit 2
    ;;
esac
syno_authority="${SYNO_URL#https://}"
syno_authority="${syno_authority%%/*}"
case "$syno_authority" in
  ''|:*|\[\]|\[\]:*)
    printf '%s\n' "ERROR: SYNO_URL must include a hostname" >&2
    exit 2
    ;;
  *@*)
    printf '%s\n' "ERROR: SYNO_URL must not contain embedded credentials" >&2
    exit 2
    ;;
esac

# 1. Unauthenticated API discovery (SYNO.API.Info)
if [ -n "${SYNO_CA_BUNDLE:-}" ]; then
  case "$SYNO_CA_BUNDLE" in
    *[[:cntrl:]]*)
      printf '%s\n' "ERROR: SYNO_CA_BUNDLE must not contain control characters" >&2
      exit 2
      ;;
  esac
  curl -g -fsS --proto '=https' --proto-redir '=https' --max-redirs 0 \
    --connect-timeout 10 --max-time 25 --cacert "$SYNO_CA_BUNDLE" \
    "${SYNO_URL}/webapi/query.cgi?api=SYNO.API.Info&version=1&method=query&query=SYNO.API.Auth,SYNO.DSM.Info"
else
  curl -g -fsS --proto '=https' --proto-redir '=https' --max-redirs 0 \
    --connect-timeout 10 --max-time 25 \
    "${SYNO_URL}/webapi/query.cgi?api=SYNO.API.Info&version=1&method=query&query=SYNO.API.Auth,SYNO.DSM.Info"
fi
printf '\n'
exit 0
