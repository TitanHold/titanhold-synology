"""Repository structure, Antigravity plugin schema, parity matrix, and validator tests."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import validate_repo  # noqa: E402


class TestRepoStructure(unittest.TestCase):
    def test_validate_repo_passes(self) -> None:
        errs = validate_repo.validate()
        self.assertEqual(errs, [], msg="\n".join(errs))

    def test_parity_matrix_covers_all_skills_and_mcp_tools(self) -> None:
        matrix = (ROOT / "knowledge" / "parity-matrix.md").read_text(encoding="utf-8")
        for skill_dir in sorted((ROOT / "skills").iterdir()):
            if skill_dir.is_dir():
                self.assertIn(skill_dir.name, matrix, msg=f"Missing skill in parity-matrix.md: {skill_dir.name}")
        for tool in ("syno_search", "syno_execute"):
            self.assertIn(tool, matrix, msg=f"Missing MCP tool in parity-matrix.md: {tool}")

    def test_plugin_manifest_fields(self) -> None:
        manifest = json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))
        self.assertRegex(manifest["name"], r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
        self.assertLessEqual(len(manifest.get("suggestedPrompts", [])), 3)
        self.assertTrue((ROOT / manifest["logo"]).is_file())
