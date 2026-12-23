"""Repository structure, Antigravity plugin schema, parity matrix, and validator tests."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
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

    def test_validate_repo_catches_p2_13_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp) / "repo"
            tmp_root.mkdir()
            (tmp_root / "schemas").mkdir()
            shutil.copy(ROOT / "schemas" / "script-meta.schema.json", tmp_root / "schemas" / "script-meta.schema.json")
            (tmp_root / "docs").mkdir()
            (tmp_root / "tests").mkdir()
            (tmp_root / "audits").mkdir()
            (tmp_root / "scripts" / "dsm" / "diagnostics").mkdir(parents=True)

            # Markdown: ignore links in fenced blocks & inline code, reject file:// and root escape
            (tmp_root / "README.md").write_text(
                "\n".join(
                    [
                        "```markdown",
                        "[ignored](file:///etc/passwd)",
                        "[ignored-rel](../../outside.md)",
                        "```",
                        "Inline `[also-ignored](file:///tmp/x)` and `[ok](docs/ok.md)`",
                        "[bad-file](file:///etc/hosts)",
                        "[escape](../outside.md)",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            (tmp_root / "docs" / "ok.md").write_text("ok\n", encoding="utf-8")

            # Bare CR byte
            (tmp_root / "bare_cr.txt").write_bytes(b"line1\rline2\n")

            # Companion script_path stem mismatch & variable default type mismatch
            (tmp_root / "scripts" / "dsm" / "diagnostics" / "alpha.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (tmp_root / "scripts" / "dsm" / "diagnostics" / "beta.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (tmp_root / "scripts" / "dsm" / "diagnostics" / "alpha.meta.json").write_text(
                json.dumps(
                    {
                        "id": "alpha-check",
                        "name": "Alpha Check",
                        "description": "Checks alpha diagnostics cleanly.",
                        "version": "1.0.0",
                        "platform": "dsm",
                        "language": "sh",
                        "category": "diagnostics",
                        "script_path": "scripts/dsm/diagnostics/beta.sh",
                        "run_as": "either",
                        "dsm_versions": ["7.2"],
                        "timeout_seconds": 30,
                        "mutates_system": False,
                        "variables": [
                            {"name": "DRY_RUN", "type": "boolean", "required": False, "default": "0", "description": "bad default"},
                            {"name": "RETRIES", "type": "integer", "required": False, "default": True, "description": "bool not int"},
                        ],
                        "exit_codes": {"0": "ok", "1": "fail"},
                        "tags": ["test"],
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            (tmp_root / "scripts" / "dsm" / "diagnostics" / "beta.meta.json").write_text(
                json.dumps(
                    {
                        "id": "beta-check",
                        "name": "Beta Check",
                        "description": "Checks beta diagnostics cleanly.",
                        "version": "1.0.0",
                        "platform": "dsm",
                        "language": "sh",
                        "category": "diagnostics",
                        "script_path": "scripts/dsm/diagnostics/beta.sh",
                        "run_as": "either",
                        "dsm_versions": ["7.2"],
                        "timeout_seconds": 30,
                        "mutates_system": False,
                        "variables": [],
                        "exit_codes": {"0": "ok", "1": "fail"},
                        "tags": ["test"],
                    }
                )
                + "\n",
                encoding="utf-8",
            )

            # Secret regex: flag real password in config.yml, allow .env.example/docs/tests/audits
            (tmp_root / "config.yml").write_text("SYNO_PASSWORD=SuperRealSecret99\n", encoding="utf-8")
            (tmp_root / ".env.example").write_text("SYNO_PASSWORD=SuperRealSecret99\n", encoding="utf-8")
            (tmp_root / "docs" / "sample.md").write_text("SYNO_PASSWORD=SuperRealSecret99\n", encoding="utf-8")
            (tmp_root / "tests" / "fixture.txt").write_text("SYNO_PASSWORD=SuperRealSecret99\n", encoding="utf-8")
            (tmp_root / "audits" / "report.md").write_text("SYNO_PASSWORD=SuperRealSecret99\n", encoding="utf-8")

            errs = validate_repo.validate(tmp_root)
            joined = "\n".join(errs)
            self.assertNotIn("file:///etc/passwd", joined)
            self.assertNotIn("../../outside.md", joined)
            self.assertNotIn("file:///tmp/x", joined)
            self.assertIn("disallowed file:// link 'file:///etc/hosts'", joined)
            self.assertIn("relative link escapes repo root '../outside.md'", joined)
            self.assertIn("bare_cr.txt: contains bare CR byte(s)", joined)
            self.assertIn("must match companion script 'scripts/dsm/diagnostics/alpha.sh'", joined)
            self.assertIn("variables[0] (DRY_RUN) default '0' does not match declared type 'boolean'", joined)
            self.assertIn("variables[1] (RETRIES) default True does not match declared type 'integer'", joined)
            self.assertIn("config.yml: matched Synology secret pattern", joined)
            self.assertNotIn(".env.example: matched Synology secret pattern", joined)
            self.assertNotIn("docs/sample.md: matched Synology secret pattern", joined)
            self.assertNotIn("tests/fixture.txt: matched Synology secret pattern", joined)
            self.assertNotIn("audits/report.md: matched Synology secret pattern", joined)

    def test_snippets_hardening_checks(self) -> None:
        ps_src = (ROOT / "scripts" / "snippets" / "powershell.ps1").read_text(encoding="utf-8")
        self.assertTrue(ps_src.isascii(), msg="powershell.ps1 must be 100% ASCII-only")
        for token in ("function Test-SynoApiInfo", "function Confirm-SynoSharePath", "%2e|%2f|%5c", "MaximumRedirection 0", "Split('/')"):
            self.assertIn(token, ps_src)

        sh_bin = shutil.which("sh")
        if os.name == "nt" or not sh_bin:
            self.skipTest("POSIX sh required")
        curl_sh = ROOT / "scripts" / "snippets" / "curl.sh"
        for bad_url in ("https://:5001", "https://[]:5001", "https://[]"):
            res = subprocess.run(
                [sh_bin, str(curl_sh)],
                env={"PATH": os.environ.get("PATH", ""), "SYNO_URL": bad_url},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 2, msg=f"Expected exit 2 for {bad_url}: {res.stderr}")

        for bad_ca in ("/tmp/ca\n.pem", "/tmp/ca\x1b.pem", "/tmp/ca\r.pem"):
            res = subprocess.run(
                [sh_bin, str(curl_sh)],
                env={"PATH": os.environ.get("PATH", ""), "SYNO_URL": "https://127.0.0.1:5001", "SYNO_CA_BUNDLE": bad_ca},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 2, msg=f"Expected exit 2 for SYNO_CA_BUNDLE={bad_ca!r}: {res.stderr}")
