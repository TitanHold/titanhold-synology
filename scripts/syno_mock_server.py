"""Run a loopback real-TLS Mock Synology DSM server for offline verification."""

from __future__ import annotations

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from syno.cli import cmd_mock_server  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(cmd_mock_server())
