"""Unit tests for SYNO.* registry search and 2-tool stdio JSON-RPC 2.0 MCP server."""

from __future__ import annotations

import io
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from syno.catalog import search_apis
from syno.config import SynologyConfig
from syno.mcp_server import handle_jsonrpc_message, serve_stdio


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
