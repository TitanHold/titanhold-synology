"""Execute a DSM WebAPI call (human equivalent of syno_execute; read-only by default)."""

from __future__ import annotations

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from syno.cli import cmd_request  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(cmd_request())
