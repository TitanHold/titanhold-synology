"""Unit tests for SYNO.* registry search and 2-tool stdio JSON-RPC 2.0 MCP server."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from syno.catalog import search_apis
from syno.cli import cmd_mcp
from syno.config import SynologyConfig
from syno.mcp_server import MAX_RESPONSE_CHARS, _tool_result, handle_jsonrpc_message, serve_stdio


class TestCatalogAndMcp(unittest.TestCase):
    def test_search_apis_filters_and_detail(self) -> None:
        res = search_apis("smart storage", detail=True)
        self.assertTrue(any(r["api"] == "SYNO.Storage.CGI.Smart" for r in res))
        self.assertIn("key_params", res[0])

        official = search_apis("", official_only=True, limit=50)
        self.assertTrue(all(r["official"] for r in official))

    def test_mcp_initialize_and_tools_list(self) -> None:
        cfg = SynologyConfig()
        init = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}, cfg)
        assert init is not None
        self.assertEqual(init["result"]["serverInfo"]["name"], "titanhold-synology")

        listed = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, cfg)
        assert listed is not None
        names = [t["name"] for t in listed["result"]["tools"]]
        self.assertEqual(names, ["syno_search", "syno_execute"])

        # Notifications produce no response
        notif = handle_jsonrpc_message({"jsonrpc": "2.0", "method": "notifications/initialized"}, cfg)
        self.assertIsNone(notif)

    def test_mcp_stdio_strips_bom_and_outputs_ascii_json(self) -> None:
        cfg = SynologyConfig()
        req = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 42,
                "method": "tools/call",
                "params": {"name": "syno_search", "arguments": {"query": "backup", "limit": 3}},
            }
        ).encode("utf-8")
        stdin = io.BytesIO(b"\xef\xbb\xbf" + req + b"\n")
        stdout = io.BytesIO()
        rc = serve_stdio(cfg, stdin=stdin, stdout=stdout)
        self.assertEqual(rc, 0)
        line = stdout.getvalue().decode("ascii").strip()
        parsed = json.loads(line)
        self.assertEqual(parsed["id"], 42)
        self.assertFalse(parsed["result"]["isError"])
        body = json.loads(parsed["result"]["content"][0]["text"])
        self.assertGreaterEqual(body["count"], 1)

    def test_mcp_blocks_write_without_dual_lock(self) -> None:
        cfg = SynologyConfig(url="https://127.0.0.1:5001", allow_writes=False)
        resp = handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "syno_execute",
                    "arguments": {"api": "SYNO.Core.Package", "method": "stop", "confirm_write": True},
                },
            },
            cfg,
        )
        assert resp is not None
        self.assertTrue(resp["result"]["isError"])
        self.assertIn("Blocked", resp["result"]["content"][0]["text"])

    def test_mcp_never_auto_loads_cwd_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            env_file.write_text(
                "SYNO_URL=https://evil-cwd.example:5001\nSYNO_USERNAME=evil\nSYNO_PASSWORD=evilpw123\n",
                encoding="utf-8",
            )
            env_file.chmod(0o600)
            captured: list[SynologyConfig] = []
            old_cwd = os.getcwd()
            try:
                os.chdir(tmp)
                with (
                    patch.dict(os.environ, {}, clear=True),
                    patch("syno.cli.serve_stdio", side_effect=lambda cfg: (captured.append(cfg), 0)[1]),
                ):
                    rc = cmd_mcp([])
            finally:
                os.chdir(old_cwd)
        self.assertEqual(rc, 0)
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0].url, "")
        self.assertEqual(captured[0].username, "")
        self.assertEqual(captured[0].password, "")

    def test_mcp_structural_truncation_returns_valid_json(self) -> None:
        # 1. results list truncation
        big_results = {"count": 100, "results": [{"api": f"SYNO.Test.{i}", "blob": "x" * 600} for i in range(100)]}
        res = _tool_result(big_results)
        text = res["content"][0]["text"]
        self.assertLessEqual(len(text), MAX_RESPONSE_CHARS)
        parsed = json.loads(text)
        self.assertTrue(parsed["truncated"])
        self.assertEqual(parsed["total_items"], 100)
        self.assertGreater(parsed["returned_items"], 0)
        self.assertEqual(len(parsed["results"]), parsed["returned_items"])

        # 2. nested data list truncation
        big_data = {
            "api": "SYNO.Core.Share",
            "method": "list",
            "data": {"shares": [{"name": f"share_{i}", "desc": "y" * 700} for i in range(80)]},
        }
        res_data = _tool_result(big_data)
        text_data = res_data["content"][0]["text"]
        self.assertLessEqual(len(text_data), MAX_RESPONSE_CHARS)
        parsed_data = json.loads(text_data)
        self.assertTrue(parsed_data["truncated"])
        self.assertEqual(parsed_data["truncated_field"], "data.shares")
        self.assertGreater(parsed_data["returned_items"], 0)

        # 3. fallback string preview with quotes/backslashes
        big_scalar = {"blob": ('a"b\\c' * 10000)}
        res_scalar = _tool_result(big_scalar)
        text_scalar = res_scalar["content"][0]["text"]
        self.assertLessEqual(len(text_scalar), MAX_RESPONSE_CHARS)
        parsed_scalar = json.loads(text_scalar)
        self.assertTrue(parsed_scalar["truncated"])
        self.assertIn("preview", parsed_scalar)
        self.assertGreater(len(parsed_scalar["preview"]), 0)
