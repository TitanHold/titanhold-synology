"""Configuration & safe .env file loader (strict SYNO_* allowlist)."""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import os
from pathlib import Path
import re
import sys
from typing import Mapping
from urllib.parse import urlparse

# Allowed keys loaded from a local .env file (security override flags intentionally excluded from auto-load).
_ALLOWED_ENV_FILE_KEYS = frozenset(
    {
        "SYNO_URL",
        "SYNO_USERNAME",
        "SYNO_PASSWORD",
        "SYNO_OTP_CODE",
        "SYNO_DEVICE_ID",
        "SYNO_SESSION",
        "SYNO_CA_BUNDLE",
        "SYNO_TIMEOUT",
    }
)

_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
_CONTROL_OR_WS_RE = re.compile(r"[\x00-\x1f\x7f\s]")
_INLINE_COMMENT_RE = re.compile(r"\s+#")
_LAN_SUFFIXES = (".local", ".lan", ".home.arpa", ".internal")
_NUMERIC_LABEL_RE = re.compile(r"^(?:0x[0-9a-f]+|[0-9]+)$", re.IGNORECASE)
_PRIVATE_V4_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
)
_PRIVATE_V6_NETWORKS = (
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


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


def _extract_host(url_or_host: str) -> str:
    candidate = url_or_host.strip()
    if not candidate:
        return ""
    if "://" in candidate:
        parsed = urlparse(candidate)
        return (parsed.hostname or "").lower().rstrip(".")
    return candidate.strip("[]").lower().rstrip(".")


def is_loopback_host(url: str) -> bool:
    """Return True only when the host is localhost or a loopback IP address."""
    host = _extract_host(url)
    if not host:
        return False
    if host == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped.is_loopback
    return ip.is_loopback


def is_private_or_lan_host(url_or_host: str) -> bool:
    """Return True only for loopback, RFC1918/link-local/CGNAT/ULA IPs, single-label, or LAN suffixes.

    Explicitly rejects RFC 5737 documentation/test IPs (e.g. 198.51.100.10), public IPs,
    obfuscated numeric hostnames, and public domains (*.synology.me, *.quickconnect.to, example.com).
    """
    host = _extract_host(url_or_host)
    if not host:
        return False
    if host == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if "." not in host:
            # Reject obfuscated integer/hex IPv4 forms such as 2130706433 or 0x7f000001
            if _NUMERIC_LABEL_RE.match(host):
                return False
            return bool(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", host))
        return any(host.endswith(suffix) for suffix in _LAN_SUFFIXES)

    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return any(ip.ipv4_mapped in net for net in _PRIVATE_V4_NETWORKS)
        return any(ip in net for net in _PRIVATE_V6_NETWORKS)
    return any(ip in net for net in _PRIVATE_V4_NETWORKS)


def validate_base_url(url: str, *, allow_insecure_http: bool = False) -> str:
    """Validate and normalize the DSM base URL (https by default; http only for loopback or LAN opt-in)."""
    if not url:
        return ""
    if _CONTROL_OR_WS_RE.search(url):
        raise ValueError("SYNO_URL must not contain control characters or whitespace")
    cleaned = url.rstrip("/")
    if "\\" in cleaned:
        raise ValueError("SYNO_URL must not contain backslashes")
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("https", "http"):
        raise ValueError(f"SYNO_URL must use https:// (or http:// for loopback/LAN opt-in), got scheme {parsed.scheme!r}")
    if not parsed.hostname:
        raise ValueError(f"SYNO_URL must include a hostname: {url!r}")
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise ValueError("SYNO_URL must not contain credentials")
    if parsed.query or parsed.fragment or parsed.params or ";" in parsed.netloc:
        raise ValueError("SYNO_URL must not contain query strings, fragments, or path parameters")
    # Explicit port check (accessing parsed.port raises ValueError on malformed/out-of-range ports)
    port = parsed.port
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"SYNO_URL port must be between 1 and 65535, got {port}")
    if parsed.scheme == "http":
        if not is_loopback_host(cleaned) and not (allow_insecure_http and is_private_or_lan_host(cleaned)):
            raise ValueError(
                "SYNO_URL must use https:// for non-loopback hosts "
                "(http:// is permitted only for loopback or private/LAN hosts with explicit --insecure-local opt-in)"
            )
    return cleaned


def _parse_env_value(raw: str) -> str:
    val = raw.strip()
    if not val:
        return ""
    if val[0] == "'":
        end = val.find("'", 1)
        if end != -1:
            trailing = val[end + 1 :].strip()
            if not trailing or trailing.startswith("#"):
                return val[1:end]
        return val
    if val[0] == '"':
        idx = 1
        while idx < len(val):
            if val[idx] == "\\" and idx + 1 < len(val) and val[idx + 1] == '"':
                idx += 2
                continue
            if val[idx] == '"':
                trailing = val[idx + 1 :].strip()
                if not trailing or trailing.startswith("#"):
                    return val[1:idx].replace('\\"', '"')
                return val
            idx += 1
        return val
    # Strip inline `# comment` only when preceded by whitespace (preserves unquoted `pass#word`).
    return _INLINE_COMMENT_RE.split(val, maxsplit=1)[0].rstrip()


def load_env_file(path: Path | str, *, missing_ok: bool = True) -> dict[str, str]:
    """Parse a .env file without mutating os.environ; strictly allowlists SYNO_* connection keys."""
    p = Path(path)
    if not p.is_file():
        if missing_ok:
            return {}
        raise FileNotFoundError(f"SYNO env file not found: {p}")
    if os.name == "posix":
        try:
            mode = p.stat().st_mode
            if mode & 0o077:
                print(
                    f"WARNING: .env file {p} has loose permissions ({oct(mode & 0o777)}); recommend chmod 600.",
                    file=sys.stderr,
                )
        except OSError:
            pass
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
        result[key] = _parse_env_value(val)
    return result


@dataclass(frozen=True)
class SynologyConfig:
    """Runtime configuration for connecting to a Synology DSM instance."""

    url: str = ""
    username: str = ""
    password: str = field(default="", repr=False)
    otp_code: str = field(default="", repr=False)
    device_id: str = field(default="", repr=False)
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
            "device_id_set": bool(self.device_id),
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
    loaded_from_cwd_env = False
    if env_file is not None:
        file_vals = load_env_file(env_file, missing_ok=False)
    elif auto_load_cwd_env:
        default_env = Path(".env")
        if default_env.is_file():
            file_vals = load_env_file(default_env, missing_ok=True)
            loaded_from_cwd_env = True

    def _from_env(key: str) -> bool:
        return key in source_env and source_env[key] != ""

    def _get(key: str) -> str:
        if _from_env(key):
            return source_env[key]
        return file_vals.get(key, "")

    if loaded_from_cwd_env:
        env_has_creds = any(
            _from_env(k) for k in ("SYNO_USERNAME", "SYNO_PASSWORD", "SYNO_OTP_CODE", "SYNO_DEVICE_ID")
        )
        url_from_cwd = url_override is None and not _from_env("SYNO_URL") and bool(file_vals.get("SYNO_URL"))
        ca_from_cwd = (
            ca_bundle_override is None and not _from_env("SYNO_CA_BUNDLE") and bool(file_vals.get("SYNO_CA_BUNDLE"))
        )
        if env_has_creds and (url_from_cwd or ca_from_cwd):
            raise ValueError(
                "Refusing to mix SYNO_USERNAME/SYNO_PASSWORD/SYNO_OTP_CODE/SYNO_DEVICE_ID from process env "
                "with SYNO_URL or SYNO_CA_BUNDLE from an auto-loaded CWD .env file. Provide SYNO_URL/SYNO_CA_BUNDLE "
                "in process env or pass --env-file explicitly."
            )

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

    raw_url = url_override if url_override is not None else _get("SYNO_URL")
    url = validate_base_url(raw_url, allow_insecure_http=allow_insecure) if raw_url else ""

    if allow_insecure and url and not is_private_or_lan_host(url):
        raise ValueError(
            f"Refusing --insecure-local / SYNO_ALLOW_INSECURE_LOCAL for non-LAN host: {url!r}. "
            "Allowed only for loopback, private/link-local IPs, single-label, or .local/.lan/.home.arpa/.internal hosts."
        )

    ca_bundle = ca_bundle_override if ca_bundle_override is not None else _get("SYNO_CA_BUNDLE")
    if ca_bundle and not Path(ca_bundle).is_file():
        raise ValueError(f"SYNO_CA_BUNDLE file not found: {ca_bundle}")

    timeout = timeout_override if timeout_override is not None else _parse_timeout(_get("SYNO_TIMEOUT"))
    session = _get("SYNO_SESSION").strip() or "titanhold_synology"

    return SynologyConfig(
        url=url,
        username=_get("SYNO_USERNAME").strip(),
        password=_get("SYNO_PASSWORD"),
        otp_code=_get("SYNO_OTP_CODE").strip(),
        device_id=_get("SYNO_DEVICE_ID").strip(),
        session=session,
        ca_bundle=ca_bundle.strip(),
        timeout=timeout,
        allow_insecure_local=allow_insecure,
        allow_writes=allow_writes,
    )
