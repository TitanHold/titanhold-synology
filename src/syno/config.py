"""Configuration & safe .env file loader (strict SYNO_* allowlist)."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
from typing import Mapping
from urllib.parse import urlparse

# Allowed keys loaded from a local .env file (security override flags intentionally excluded from auto-load).
_ALLOWED_ENV_FILE_KEYS = frozenset(
    {
        "SYNO_URL",
        "SYNO_USERNAME",
        "SYNO_PASSWORD",
        "SYNO_OTP_CODE",
        "SYNO_SESSION",
        "SYNO_CA_BUNDLE",
        "SYNO_TIMEOUT",
    }
)

_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})


def _parse_bool(raw: str | None, default: bool = False) -> bool:
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in _TRUE_VALUES


def _parse_timeout(raw: str | None, default: float = 30.0) -> float:
    if raw is None or raw.strip() == "":
        return default
    try:
        val = float(raw.strip())
    except ValueError as exc:
        raise ValueError(f"SYNO_TIMEOUT must be a number, got {raw!r}") from exc
    if not (1.0 <= val <= 120.0):
        raise ValueError(f"SYNO_TIMEOUT must be between 1 and 120 seconds, got {val}")
    return val


def validate_base_url(url: str) -> str:
    """Validate and normalize the DSM base URL (https/http with host, no query/fragment)."""
    cleaned = url.strip().rstrip("/")
    if not cleaned:
        return ""
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("https", "http"):
        raise ValueError(f"SYNO_URL must use https:// or http://, got scheme {parsed.scheme!r}")
    if not parsed.hostname:
        raise ValueError(f"SYNO_URL must include a hostname: {url!r}")
    if parsed.query or parsed.fragment or parsed.username or parsed.password:
        raise ValueError("SYNO_URL must not contain credentials, query strings, or fragments")
    return cleaned


def is_loopback_host(url: str) -> bool:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    return host in ("127.0.0.1", "localhost", "::1")


def load_env_file(path: Path | str) -> dict[str, str]:
    """Parse a .env file without mutating os.environ; strictly allowlists SYNO_* connection keys."""
    p = Path(path)
    if not p.is_file():
        return {}
    result: dict[str, str] = {}
    for raw_line in p.read_text(encoding="utf-8-sig").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        if key not in _ALLOWED_ENV_FILE_KEYS:
            continue
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        result[key] = val
    return result


@dataclass(frozen=True)
class SynologyConfig:
    """Runtime configuration for connecting to a Synology DSM instance."""

    url: str = ""
    username: str = ""
    password: str = ""
    otp_code: str = ""
    session: str = "titanhold_synology"
    ca_bundle: str = ""
    timeout: float = 30.0
    allow_insecure_local: bool = False
    allow_writes: bool = False

    def has_credentials(self) -> bool:
        return bool(self.url and self.username and self.password)

    def public_summary(self) -> dict[str, object]:
        """Return a redacted summary safe for console output or health checks."""
        return {
            "url": self.url or None,
            "username_set": bool(self.username),
            "password_set": bool(self.password),
            "otp_code_set": bool(self.otp_code),
            "session": self.session,
            "ca_bundle": self.ca_bundle or None,
            "timeout": self.timeout,
            "allow_insecure_local": self.allow_insecure_local,
            "allow_writes": self.allow_writes,
            "is_loopback": is_loopback_host(self.url) if self.url else False,
            "credentials_ready": self.has_credentials(),
        }


def load_config(
    *,
    env: Mapping[str, str] | None = None,
    env_file: Path | str | None = None,
    auto_load_cwd_env: bool = True,
    url_override: str | None = None,
    ca_bundle_override: str | None = None,
    insecure_local_override: bool | None = None,
    allow_writes_override: bool | None = None,
    timeout_override: float | None = None,
) -> SynologyConfig:
    """Load SynologyConfig from process env plus optional .env file (env wins over .env)."""
    source_env: Mapping[str, str] = os.environ if env is None else env
    file_vals: dict[str, str] = {}
    if env_file is not None:
        file_vals = load_env_file(env_file)
    elif auto_load_cwd_env:
        default_env = Path(".env")
        if default_env.is_file():
            file_vals = load_env_file(default_env)

    def _get(key: str) -> str:
        if key in source_env and source_env[key] != "":
            return source_env[key]
        return file_vals.get(key, "")

    raw_url = url_override if url_override is not None else _get("SYNO_URL")
    url = validate_base_url(raw_url) if raw_url else ""

    ca_bundle = ca_bundle_override if ca_bundle_override is not None else _get("SYNO_CA_BUNDLE")
    if ca_bundle and not Path(ca_bundle).is_file():
        raise ValueError(f"SYNO_CA_BUNDLE file not found: {ca_bundle}")

    # Security flags are read ONLY from process env or explicit CLI overrides, never from .env files.
    allow_insecure = (
        insecure_local_override
        if insecure_local_override is not None
        else _parse_bool(source_env.get("SYNO_ALLOW_INSECURE_LOCAL"), False)
    )
    allow_writes = (
        allow_writes_override
        if allow_writes_override is not None
        else _parse_bool(source_env.get("SYNO_MCP_ALLOW_WRITES"), False)
    )
    timeout = timeout_override if timeout_override is not None else _parse_timeout(_get("SYNO_TIMEOUT"))
    session = _get("SYNO_SESSION").strip() or "titanhold_synology"

    return SynologyConfig(
        url=url,
        username=_get("SYNO_USERNAME").strip(),
        password=_get("SYNO_PASSWORD"),
        otp_code=_get("SYNO_OTP_CODE").strip(),
        session=session,
        ca_bundle=ca_bundle.strip(),
        timeout=timeout,
        allow_insecure_local=allow_insecure,
        allow_writes=allow_writes,
    )
