"""Unified CLI entrypoint for titanhold-synology."""

from __future__ import annotations

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from syno.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
