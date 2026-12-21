# Troubleshooting & Common DSM Error Codes

| Code | Meaning | Typical Fix |
| :--- | :--- | :--- |
| `101` | Missing `api`, `version`, or `method` | Confirm all 3 params are passed |
| `102` | API does not exist | Verify package is installed & check `SYNO.API.Info` |
| `103` | Method does not exist | Check method spelling against `SYNO.API.Info` version |
| `104` | Version unsupported | Lower/match version to `maxVersion` from `SYNO.API.Info` |
| `105` | Insufficient privilege | Account lacks permission (or missing/mismatched `X-SYNO-TOKEN`) |
| `106` / `107` | Session timeout / duplicate login | Re-authenticate; use a unique `SYNO_SESSION` label per tool |
| `119` | Invalid or expired `_sid` | Re-run login |
| `400` | Bad username or password | Verify credentials |
| `403` / `404` / `406` | 2FA / OTP required or invalid | Provide `SYNO_OTP_CODE` or use a dedicated non-OTP LAN monitoring account where appropriate |
| `407` | IP blocked by Auto Block | Unblock IP in `Control Panel > Security > Protection > Auto Block` |

## TLS & Shell Pitfalls

- **Self-signed cert error**: Export the NAS cert and pass `--ca-bundle <pem>` rather than disabling verification globally.
- **BusyBox `ash` syntax error**: Re-run `shellcheck -s sh` and remove Bashisms (`[[ ]]`, arrays, `set -o pipefail`).
