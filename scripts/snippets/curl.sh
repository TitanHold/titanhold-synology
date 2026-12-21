#!/bin/sh
# POSIX sh curl helpers for Synology DSM 7.x WebAPI.
# Credentials come from environment variables; TLS stays verified unless SYNO_CA_BUNDLE is set.
set -eu

SYNO_URL="${SYNO_URL:?Set SYNO_URL (e.g. https://nas.local:5001)}"
case "$SYNO_URL" in
  https://*|http://*) ;;
  *)
    printf '%s\n' "ERROR: SYNO_URL must start with https:// or http://" >&2
    exit 2
    ;;
esac
SYNO_URL="${SYNO_URL%/}"

curl_tls_args=""
if [ -n "${SYNO_CA_BUNDLE:-}" ]; then
  curl_tls_args="--cacert"
fi

# 1. Unauthenticated API discovery (SYNO.API.Info)
if [ -n "$curl_tls_args" ]; then
  curl -sS --fail-with-body "$curl_tls_args" "$SYNO_CA_BUNDLE" \
    "${SYNO_URL}/webapi/query.cgi?api=SYNO.API.Info&version=1&method=query&query=SYNO.API.Auth,SYNO.DSM.Info"
else
  curl -sS --fail-with-body \
    "${SYNO_URL}/webapi/query.cgi?api=SYNO.API.Info&version=1&method=query&query=SYNO.API.Auth,SYNO.DSM.Info"
fi
printf '\n'
exit 0
