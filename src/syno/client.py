"""Zero-dependency Synology DSM 7.x WebAPI client (stdlib urllib + ssl).

Enforces:
- Strict TLS verification by default (CA bundle supported; insecure requires explicit opt-in)
- Explicit (api, method) read-only allowlist (never relies on HTTP verb alone)
- Secret redaction in exceptions, logs, and returned data
- Bounded retry/backoff on transient HTTP 429/502/503/504 responses
"""

from __future__ import annotations

import json
import re
import ssl
import time
from typing import Any, Mapping
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from .catalog import get_api_entry, is_read_only_call
from .config import SynologyConfig, is_loopback_host

_API_NAME_RE = re.compile(r"^SYNO\.[A-Za-z0-9._-]+$")
_METHOD_RE = re.compile(r"^[A-Za-z0-9_]+$")
_CGI_PATH_RE = re.compile(r"^[A-Za-z0-9._/-]+\.cgi$")

_SECRET_KEYS = frozenset(
    {
        "passwd",
        "password",
        "otp_code",
        "sid",
        "_sid",
        "synotoken",
        "x-syno-token",
        "cookie",
        "set-cookie",
        "authorization",
        "did",
    }
)

_SECRET_TEXT_RE = re.compile(
    r"((?:passwd|password|otp_code|_sid|sid|synotoken|x-syno-token)\s*[=:]\s*)([^\s&;,'\"}\]]+)",
    re.IGNORECASE,
)

# Common DSM WebAPI error codes (from Synology WebAPI docs)
DSM_ERROR_HINTS: dict[int, str] = {
    100: "Unknown error",
    101: "No parameter of API, method, or version",
    102: "The requested API does not exist",
    103: "The requested method does not exist",
    104: "The requested version does not support the functionality",
    105: "The logged in session does not have permission",
    106: "Session timeout",
    107: "Session interrupted by duplicate login",
    119: "Invalid or expired SID",
    400: "No such account or incorrect password",
    401: "Account disabled",
    402: "Permission denied",
    403: "2-step verification code required",
    404: "Failed to authenticate 2-step verification code",
    406: "Enforce 2-step verification for this account",
    407: "Blocked IP source (Auto Block)",
    408: "Expired password cannot change",
    409: "Expired password",
    410: "Password must be changed",
}

_TRANSIENT_HTTP = frozenset({429, 502, 503, 504})


class SynologyError(Exception):
    """Base exception for Synology toolkit errors."""


class SynologyReadOnlyError(SynologyError):
    """Raised when a mutating or unallowlisted (api, method) call is blocked."""


class SynologyApiError(SynologyError):
    """Raised when DSM returns a WebAPI error envelope or HTTP error."""

    def __init__(self, message: str, *, code: int | None = None, http_status: int | None = None) -> None:
        super().__init__(redact_text(message))
        self.code = code
        self.http_status = http_status


def redact_text(value: str, extra_secrets: tuple[str, ...] = ()) -> str:
    """Scrub secret query parameters and known runtime tokens from a string."""
    out = _SECRET_TEXT_RE.sub(r"\1[REDACTED]", value)
    for secret in extra_secrets:
        if secret and len(secret) >= 4:
            out = out.replace(secret, "[REDACTED]")
    return out


def redact_data(obj: Any) -> Any:
    """Recursively redact sensitive keys in dicts/lists."""
    if isinstance(obj, Mapping):
        return {
            str(k): ("[REDACTED]" if str(k).lower() in _SECRET_KEYS else redact_data(v))
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [redact_data(item) for item in obj]
    if isinstance(obj, str):
        return redact_text(obj)
    return obj


def validate_api_name(api: str) -> str:
    cleaned = api.strip()
    if not _API_NAME_RE.match(cleaned):
        raise ValueError(f"Invalid Synology API name: {api!r}")
    return cleaned


def validate_method_name(method: str) -> str:
    cleaned = method.strip()
    if not _METHOD_RE.match(cleaned):
        raise ValueError(f"Invalid Synology method name: {method!r}")
    return cleaned


def validate_cgi_path(cgi_path: str) -> str:
    cleaned = cgi_path.strip().lstrip("/")
    if cleaned.startswith("webapi/"):
        cleaned = cleaned[len("webapi/") :]
    if ".." in cleaned.split("/") or not _CGI_PATH_RE.match(cleaned):
        raise ValueError(f"Invalid Synology CGI path: {cgi_path!r}")
    return cleaned


class SynologyClient:
    """Reusable DSM 7.x WebAPI client with session lifecycle and (api, method) safety guard."""

    def __init__(self, config: SynologyConfig) -> None:
        self.config = config
        self._sid: str = ""
        self._syno_token: str = ""
        self._ssl_ctx = self._build_ssl_context(config)

    @staticmethod
    def _build_ssl_context(config: SynologyConfig) -> ssl.SSLContext:
        if config.allow_insecure_local:
            # Allow disabling verification only with explicit opt-in; warn callers via config flag.
            if config.url and not is_loopback_host(config.url):
                # Still permitted if user explicitly passed --insecure-local for a trusted LAN NAS,
                # never automatic.
                pass
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            return ctx
        if config.ca_bundle:
            return ssl.create_default_context(cafile=config.ca_bundle)
        return ssl.create_default_context()

    def _known_secrets(self) -> tuple[str, ...]:
        return tuple(s for s in (self.config.password, self.config.otp_code, self._sid, self._syno_token) if s)

    @property
    def authenticated(self) -> bool:
        return bool(self._sid)

    def _raw_request(
        self,
        cgi_path: str,
        params: dict[str, Any],
        *,
        http_method: str = "GET",
        max_retries: int = 2,
        max_bytes: int = 4 * 1024 * 1024,
    ) -> dict[str, Any]:
        if not self.config.url:
            raise SynologyError("SYNO_URL is not configured.")
        safe_cgi = validate_cgi_path(cgi_path)
        verb = http_method.upper()
        if verb not in ("GET", "POST"):
            raise ValueError(f"Unsupported HTTP verb for DSM WebAPI: {verb!r}")

        encoded_params = urlencode(
            {k: (json.dumps(v) if isinstance(v, (dict, list)) else str(v)) for k, v in params.items() if v is not None}
        )
        base_url = f"{self.config.url}/webapi/{safe_cgi}"
        headers = {"Accept": "application/json", "User-Agent": "titanhold-synology/0.1.0"}
        if self._syno_token:
            headers["X-SYNO-TOKEN"] = self._syno_token

        data_bytes: bytes | None = None
        url = base_url
        if verb == "GET":
            url = f"{base_url}?{encoded_params}" if encoded_params else base_url
        else:
            data_bytes = encoded_params.encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded; charset=utf-8"

        last_err: Exception | None = None
        for attempt in range(max_retries + 1):
            req = Request(url, data=data_bytes, headers=headers, method=verb)
            try:
                with urlopen(req, timeout=self.config.timeout, context=self._ssl_ctx) as resp:
                    body = resp.read(max_bytes + 1)
                    if len(body) > max_bytes:
                        raise SynologyApiError(f"DSM response exceeded {max_bytes} bytes limit")
                    text = body.decode("utf-8", errors="replace")
                    parsed = json.loads(text)
                    if not isinstance(parsed, dict):
                        raise SynologyApiError("Expected JSON object envelope from DSM WebAPI")
                    return parsed
            except HTTPError as exc:
                status = exc.code
                if status in _TRANSIENT_HTTP and attempt < max_retries:
                    retry_after = exc.headers.get("Retry-After") if exc.headers else None
                    delay = 0.5 * (2**attempt)
                    if retry_after and retry_after.isdigit():
                        delay = min(float(retry_after), 5.0)
                    time.sleep(delay)
                    last_err = exc
                    continue
                raise SynologyApiError(
                    redact_text(f"DSM HTTP {status} calling {safe_cgi}", self._known_secrets()),
                    http_status=status,
                ) from exc
            except (URLError, TimeoutError, json.JSONDecodeError) as exc:
                if attempt < max_retries and isinstance(exc, TimeoutError):
                    time.sleep(0.5 * (2**attempt))
                    last_err = exc
                    continue
                raise SynologyApiError(
                    redact_text(f"DSM request failed calling {safe_cgi}: {exc}", self._known_secrets())
                ) from exc
        raise SynologyApiError(redact_text(f"DSM request exhausted retries: {last_err}", self._known_secrets()))

    def login(self, *, auth_version: int = 7) -> dict[str, Any]:
        """Authenticate via SYNO.API.Auth and retain _sid and SynoToken in memory."""
        if not self.config.has_credentials():
            raise SynologyError("SYNO_URL, SYNO_USERNAME, and SYNO_PASSWORD are required for login.")
        params: dict[str, Any] = {
            "api": "SYNO.API.Auth",
            "version": int(auth_version),
            "method": "login",
            "account": self.config.username,
            "passwd": self.config.password,
            "session": self.config.session,
            "format": "sid",
            "enable_syno_token": "yes",
        }
        if self.config.otp_code:
            params["otp_code"] = self.config.otp_code
        payload = self._raw_request("entry.cgi", params, http_method="POST")
        if not payload.get("success"):
            code = int(payload.get("error", {}).get("code", 0))
            hint = DSM_ERROR_HINTS.get(code, "Login failed")
            raise SynologyApiError(f"SYNO.API.Auth login failed (code {code}): {hint}", code=code)
        data = payload.get("data") or {}
        self._sid = str(data.get("sid", ""))
        self._syno_token = str(data.get("synotoken", ""))
        return {"authenticated": bool(self._sid), "has_syno_token": bool(self._syno_token), "session": self.config.session}

    def logout(self) -> None:
        """Close the active DSM session best-effort and clear in-memory tokens."""
        sid = self._sid
        try:
            if sid:
                self._raw_request(
                    "entry.cgi",
                    {
                        "api": "SYNO.API.Auth",
                        "version": 7,
                        "method": "logout",
                        "session": self.config.session,
                        "_sid": sid,
                    },
                    http_method="POST",
                    max_retries=0,
                )
        except SynologyError:
            pass
        finally:
            self._sid = ""
            self._syno_token = ""

    def __enter__(self) -> "SynologyClient":
        if self.config.has_credentials():
            self.login()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.logout()

    def call(
        self,
        api: str,
        method: str,
        *,
        version: int | None = None,
        cgi_path: str | None = None,
        params: Mapping[str, Any] | None = None,
        http_method: str = "GET",
        confirm_write: bool = False,
    ) -> dict[str, Any]:
        """Execute a DSM WebAPI call guarded by the explicit (api, method) read-only allowlist."""
        safe_api = validate_api_name(api)
        safe_method = validate_method_name(method)

        read_only = is_read_only_call(safe_api, safe_method)
        if not read_only and not (self.config.allow_writes and confirm_write):
            raise SynologyReadOnlyError(
                f"Blocked non-allowlisted or mutating call ({safe_api}, {safe_method}). "
                "Read-only mode checks exact (api, method) pairs; pass --allow-writes (or set "
                "SYNO_MCP_ALLOW_WRITES=1 and confirm_write=true) to permit writes."
            )

        entry = get_api_entry(safe_api)
        resolved_cgi = cgi_path or (entry.path if entry else "entry.cgi")
        resolved_ver = int(version) if version is not None else (entry.max_version if entry else 1)

        req_params: dict[str, Any] = {
            "api": safe_api,
            "version": resolved_ver,
            "method": safe_method,
        }
        if params:
            for k, v in params.items():
                if k in ("api", "version", "method", "_sid"):
                    continue
                req_params[k] = v
        if self._sid and safe_api != "SYNO.API.Info":
            req_params["_sid"] = self._sid

        payload = self._raw_request(resolved_cgi, req_params, http_method=http_method)
        if not payload.get("success"):
            code = int(payload.get("error", {}).get("code", 0))
            hint = DSM_ERROR_HINTS.get(code, "DSM API error")
            raise SynologyApiError(
                f"{safe_api}.{safe_method} failed (code {code}): {hint}",
                code=code,
            )
        return redact_data(payload.get("data", {}))
