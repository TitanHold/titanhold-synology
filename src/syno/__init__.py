"""Zero-dependency Synology DSM 7.x WebAPI toolkit & MCP core."""

from __future__ import annotations

__version__ = "0.1.0"

from .catalog import SynoApiEntry, is_read_only_call, list_apis, search_apis
from .client import SynologyApiError, SynologyClient, SynologyReadOnlyError, redact_data, redact_text
from .config import SynologyConfig, load_config, load_env_file

__all__ = [
    "__version__",
    "SynoApiEntry",
    "SynologyApiError",
    "SynologyClient",
    "SynologyConfig",
    "SynologyReadOnlyError",
    "is_read_only_call",
    "list_apis",
    "load_config",
    "load_env_file",
    "redact_data",
    "redact_text",
    "search_apis",
]
