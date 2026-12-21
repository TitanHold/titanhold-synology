"""Check Synology DSM config readiness offline or probe online."""

from __future__ import annotations

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from syno.cli import cmd_health_check  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(cmd_health_check())
