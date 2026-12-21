"""Run a read-only Synology DSM posture audit (table/JSON/HTML)."""

from __future__ import annotations

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from syno.cli import cmd_audit  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(cmd_audit())
