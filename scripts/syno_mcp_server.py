"""Run the 2-tool stdio JSON-RPC 2.0 MCP server (syno_search + syno_execute)."""

from __future__ import annotations

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from syno.cli import cmd_mcp  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(cmd_mcp())
