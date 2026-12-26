"""Zero-dependency Synology DSM 7.x WebAPI client (stdlib urllib + ssl).

Enforces:
- Strict TLS verification by default (CA bundle supported; insecure requires explicit opt-in)
- Explicit (api, method) read-only allowlist (never relies on HTTP verb alone)
- Secret redaction in exceptions, logs, and returned data
- Bounded retry/backoff on transient HTTP 429/502/503/504 responses
"""

from __future__ import annotations

import http.client
import json
import re
import ssl
import time
from typing import Any, Mapping
from urllib.error import HTTPError, URLError
from urllib.parse import quote, quote_plus, urlencode, urlparse
from urllib.request import (
    HTTPDefaultErrorHandler,
    HTTPErrorProcessor,
    HTTPHandler,
    HTTPRedirectHandler,
    HTTPSHandler,
    OpenerDirector,
    ProxyHandler,
    Request,
    UnknownHandler,
)

from .catalog import get_api_entry, is_read_only_call
from .config import SynologyConfig, is_private_or_lan_host, validate_base_url

_API_NAME_RE = re.compile(r"^SYNO\.[A-Za-z0-9._-]+$")
_METHOD_RE = re.compile(r"^[A-Za-z0-9_]+$")
_CGI_PATH_RE = re.compile(r"^[A-Za-z0-9._/-]+\.cgi$")
_RESERVED_PARAM_KEYS = frozenset({"api", "version", "method", "_sid"})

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
        "device_id",
    }
)

_SECRET_JSON_RE = re.compile(
    r'(["\'](?:passwd|password|otp_code|_sid|sid|synotoken|x-syno-token|cookie|set-cookie|authorization|did|device_id)["\']\s*:\s*)'
    r'(?:"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[^\s,}\]]+)',
    re.IGNORECASE,
)
_SECRET_HEADER_RE = re.compile(
    r"(\b(?:cookie|set-cookie|authorization)\s*:\s*)([^\r\n]+)",
    re.IGNORECASE,
)
_SECRET_TEXT_RE = re.compile(
    r"(\b(?:passwd|password|otp_code|_sid|sid|synotoken|x-syno-token|did|device_id)\s*[=:]\s*)"
    r'(?:"[^"]*"|\'[^\']*\'|[^\s&;,\'"}\]]+)',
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
_SESSION_INVALID_CODES = frozenset({106, 107, 119})


class _NoRedirectHandler(HTTPRedirectHandler):
    """Block all HTTP 3xx redirects to avoid leaking X-SYNO-TOKEN or downgrading TLS."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise HTTPError(req.full_url, code, f"Refusing HTTP redirect ({code})", headers, fp)


def _extract_error_code(payload: Mapping[str, Any]) -> int:
    err = payload.get("error")
    if not isinstance(err, Mapping):
        return 0
    raw = err.get("code", 0)
    try:
        return int(raw)
    except (TypeError, ValueError):
        return 0


class SynologyError(Exception):
    """Base exception for Synology toolkit errors."""


class SynologyReadOnlyError(SynologyError):
    """Raised when a mutating or unallowlisted (api, method) call is blocked."""


class SynologyApiError(SynologyError):
    """Raised when DSM returns a WebAPI error envelope or HTTP error."""

    def __init__(
        self,
        message: str,
        *,
        code: int | None = None,
        http_status: int | None = None,
        extra_secrets: tuple[str, ...] = (),
    ) -> None:
        super().__init__(redact_text(message, extra_secrets))
        self.code = code
        self.http_status = http_status


_PCT_HEX_RE = re.compile(r"(%[0-9A-Fa-f]{2})")


def _compile_pct_variant(encoded: str) -> re.Pattern[str]:
    parts = [
        f"(?i:{re.escape(part)})" if _PCT_HEX_RE.fullmatch(part) else re.escape(part)
        for part in _PCT_HEX_RE.split(encoded)
        if part
    ]
    return re.compile("".join(parts))


def redact_text(value: str, extra_secrets: tuple[str, ...] = ()) -> str:
    """Scrub secret query/form params, headers, JSON fields, and raw/encoded runtime tokens."""
    out = _SECRET_JSON_RE.sub(r'\1"[REDACTED]"', value)
    out = _SECRET_HEADER_RE.sub(r"\1[REDACTED]", out)
    out = _SECRET_TEXT_RE.sub(r"\1[REDACTED]", out)
    raw_variants: set[str] = set()
    encoded_variants: set[str] = set()
    for secret in extra_secrets:
        if secret and len(secret) >= 3:
            raw_variants.add(secret)
            for encoded in (quote(secret, safe=""), quote_plus(secret)):
                if len(encoded) >= 3:
                    encoded_variants.add(encoded)
    for encoded in sorted(encoded_variants, key=len, reverse=True):
        out = _compile_pct_variant(encoded).sub("[REDACTED]", out)
    for variant in sorted(raw_variants, key=len, reverse=True):
        out = out.replace(variant, "[REDACTED]")
    return out


def redact_data(obj: Any, extra_secrets: tuple[str, ...] = ()) -> Any:
    """Recursively redact sensitive keys and secret substrings in dicts/lists."""
    if isinstance(obj, Mapping):
        return {
            str(k): ("[REDACTED]" if str(k).lower() in _SECRET_KEYS else redact_data(v, extra_secrets))
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [redact_data(item, extra_secrets) for item in obj]
    if isinstance(obj, str):
        return redact_text(obj, extra_secrets)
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
        if config.url:
            validate_base_url(config.url, allow_insecure_http=config.allow_insecure_local)
        self.config = config
        self._sid: str = ""
        self._syno_token: str = ""
        self._ssl_ctx = self._build_ssl_context(config)

    @staticmethod
    def _build_ssl_context(config: SynologyConfig) -> ssl.SSLContext:
        if config.allow_insecure_local:
            if config.url and not is_private_or_lan_host(config.url):
                raise ValueError(
                    f"Refusing allow_insecure_local for non-LAN host: {config.url!r}. "
                    "Allowed only for loopback, private/link-local IPs, single-label, or .local/.lan/.home.arpa/.internal hosts."
                )
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            return ctx
        if config.ca_bundle:
            return ssl.create_default_context(cafile=config.ca_bundle)
        return ssl.create_default_context()

    def _build_opener(self, scheme: str) -> OpenerDirector:
        """Build an opener without ambient proxies, redirects, file/ftp handlers, or unwanted HTTP."""
        opener = OpenerDirector()
        opener.add_handler(ProxyHandler({}))
        opener.add_handler(UnknownHandler())
        if scheme == "https":
            opener.add_handler(HTTPSHandler(context=self._ssl_ctx))
        elif scheme == "http":
            opener.add_handler(HTTPHandler())
        else:
            raise SynologyError(f"Unsupported URL scheme: {scheme!r}")
        opener.add_handler(HTTPDefaultErrorHandler())
        opener.add_handler(_NoRedirectHandler())
        opener.add_handler(HTTPErrorProcessor())
        return opener

    def _known_secrets(self) -> tuple[str, ...]:
        return tuple(
            s
            for s in (
                self.config.password,
                self.config.otp_code,
                self.config.device_id,
                self._sid,
                self._syno_token,
            )
            if s
        )

    @property
    def authenticated(self) -> bool:
        return bool(self._sid)

    def assert_call_allowed(
        self,
        api: str,
        method: str,
        *,
        cgi_path: str | None = None,
        confirm_write: bool = False,
    ) -> tuple[str, str, str]:
        """Validate (api, method), dual-lock write policy, and cgi_path lock before authenticating."""
        safe_api = validate_api_name(api)
        safe_method = validate_method_name(method)
        read_only = is_read_only_call(safe_api, safe_method)
        write_unlocked = self.config.allow_writes is True and confirm_write is True

        if not read_only and not write_unlocked:
            raise SynologyReadOnlyError(
                f"Blocked non-allowlisted or mutating call ({safe_api}, {safe_method}). "
                "Read-only mode checks exact (api, method) pairs; pass --allow-writes (or set "
                "SYNO_MCP_ALLOW_WRITES=1 and confirm_write=true) to permit writes."
            )

        entry = get_api_entry(safe_api)
        expected_cgi = entry.path if entry else "entry.cgi"
        if cgi_path is not None:
            safe_cgi = validate_cgi_path(cgi_path)
            if safe_cgi != expected_cgi and not write_unlocked:
                raise SynologyReadOnlyError(
                    f"Blocked cgi_path override ({safe_cgi!r} != cataloged {expected_cgi!r}) "
                    f"for ({safe_api}, {safe_method}) in read-only mode."
                )
            resolved_cgi = safe_cgi
        else:
            resolved_cgi = expected_cgi
        return (safe_api, safe_method, resolved_cgi)

    def _raw_request(
        self,
        cgi_path: str,
        params: dict[str, Any],
        *,
        http_method: str = "POST",
        idempotent: bool = False,
        max_retries: int = 2,
        max_bytes: int = 4 * 1024 * 1024,
    ) -> dict[str, Any]:
        if not self.config.url:
            raise SynologyError("SYNO_URL is not configured.")
        base = validate_base_url(self.config.url, allow_insecure_http=self.config.allow_insecure_local)
        parsed_scheme = urlparse(base).scheme
        safe_cgi = validate_cgi_path(cgi_path)
        verb = http_method.upper()
        if verb not in ("GET", "POST"):
            raise ValueError(f"Unsupported HTTP verb for DSM WebAPI: {verb!r}")

        encoded_params = urlencode(
            {k: (json.dumps(v) if isinstance(v, (dict, list)) else str(v)) for k, v in params.items() if v is not None}
        )
        base_url = f"{base}/webapi/{safe_cgi}"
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

        opener = self._build_opener(parsed_scheme)
        retries = max_retries if idempotent else 0
        last_err: Exception | None = None
        for attempt in range(retries + 1):
            req = Request(url, data=data_bytes, headers=headers, method=verb)
            try:
                with opener.open(req, timeout=self.config.timeout) as resp:
                    body = resp.read(max_bytes + 1)
                    if len(body) > max_bytes:
                        raise SynologyApiError(
                            f"DSM response exceeded {max_bytes} bytes limit",
                            extra_secrets=self._known_secrets(),
                        )
                    text = body.decode("utf-8", errors="replace")
                    parsed = json.loads(text)
                    if not isinstance(parsed, dict):
                        raise SynologyApiError(
                            "Expected JSON object envelope from DSM WebAPI",
                            extra_secrets=self._known_secrets(),
                        )
                    return parsed
            except HTTPError as exc:
                try:
                    status = exc.code
                    retry_after = exc.headers.get("Retry-After") if exc.headers else None
                finally:
                    exc.close()
                if idempotent and status in _TRANSIENT_HTTP and attempt < retries:
                    delay = 0.5 * (2**attempt)
                    if retry_after and retry_after.isdigit():
                        delay = min(float(retry_after), 5.0)
                    time.sleep(delay)
                    last_err = exc
                    continue
                raise SynologyApiError(
                    f"DSM HTTP {status} calling {safe_cgi}",
                    http_status=status,
                    extra_secrets=self._known_secrets(),
                ) from None
            except (URLError, TimeoutError, http.client.HTTPException, OSError, json.JSONDecodeError) as exc:
                is_timeout = isinstance(exc, TimeoutError) or (
                    isinstance(exc, URLError) and isinstance(exc.reason, TimeoutError)
                )
                if idempotent and attempt < retries and is_timeout:
                    time.sleep(0.5 * (2**attempt))
                    last_err = exc
                    continue
                raise SynologyApiError(
                    f"DSM request failed calling {safe_cgi}: {exc}",
                    extra_secrets=self._known_secrets(),
                ) from None
        raise SynologyApiError(
            f"DSM request exhausted retries: {last_err}",
            extra_secrets=self._known_secrets(),
        )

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
        if self.config.device_id:
            params["device_id"] = self.config.device_id
        payload = self._raw_request("entry.cgi", params, http_method="POST", idempotent=False, max_retries=0)
        if not payload.get("success"):
            code = _extract_error_code(payload)
            hint = DSM_ERROR_HINTS.get(code, "Login failed")
            raise SynologyApiError(
                f"SYNO.API.Auth login failed (code {code}): {hint}",
                code=code,
                extra_secrets=self._known_secrets(),
            )
        data = payload.get("data")
        if not isinstance(data, dict):
            raise SynologyApiError(
                "SYNO.API.Auth login succeeded without a data object",
                extra_secrets=self._known_secrets(),
            )
        sid = str(data.get("sid") or "").strip()
        if not sid:
            raise SynologyApiError(
                "SYNO.API.Auth login returned an empty sid",
                extra_secrets=self._known_secrets(),
            )
        self._sid = sid
        self._syno_token = str(data.get("synotoken") or "")
        return {"authenticated": True, "has_syno_token": bool(self._syno_token), "session": self.config.session}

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
                    idempotent=False,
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
        http_method: str | None = None,
        confirm_write: bool = False,
    ) -> dict[str, Any]:
        """Execute a DSM WebAPI call guarded by the explicit (api, method) read-only allowlist."""
        safe_api, safe_method, resolved_cgi = self.assert_call_allowed(
            api,
            method,
            cgi_path=cgi_path,
            confirm_write=confirm_write,
        )
        read_only = is_read_only_call(safe_api, safe_method)

        entry = get_api_entry(safe_api)
        resolved_ver = int(version) if version is not None else (entry.max_version if entry else 1)

        req_params: dict[str, Any] = {
            "api": safe_api,
            "version": resolved_ver,
            "method": safe_method,
        }
        if params:
            for k, v in params.items():
                if str(k).lower() in _RESERVED_PARAM_KEYS:
                    continue
                req_params[k] = v

        use_auth = bool(self._sid) and safe_api != "SYNO.API.Info"
        if use_auth:
            req_params["_sid"] = self._sid

        # Default authenticated calls to POST form bodies and refuse GET so _sid stays out of URL query strings.
        if http_method is None:
            resolved_verb = "POST" if use_auth else "GET"
        else:
            resolved_verb = http_method.upper()
            if use_auth and resolved_verb == "GET":
                raise ValueError(
                    "Refusing HTTP GET for authenticated DSM call so _sid is never sent in URL query strings; use POST."
                )

        payload = self._raw_request(
            resolved_cgi,
            req_params,
            http_method=resolved_verb,
            idempotent=read_only,
        )
        if not payload.get("success"):
            code = _extract_error_code(payload)
            if use_auth and code in _SESSION_INVALID_CODES:
                self._sid = ""
                self._syno_token = ""
            hint = DSM_ERROR_HINTS.get(code, "DSM API error")
            raise SynologyApiError(
                f"{safe_api}.{safe_method} failed (code {code}): {hint}",
                code=code,
                extra_secrets=self._known_secrets(),
            )
        return redact_data(payload.get("data", {}), self._known_secrets())
