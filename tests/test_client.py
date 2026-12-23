"""Unit tests for config loading, URL validation, redaction, and (api, method) guard."""

from __future__ import annotations

import contextlib
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from syno.catalog import is_read_only_call
from syno.client import (
    SynologyClient,
    SynologyReadOnlyError,
    redact_data,
    redact_text,
    validate_api_name,
    validate_cgi_path,
    validate_method_name,
)
from syno.config import SynologyConfig, load_config, load_env_file, validate_base_url


class TestConfigAndSecurity(unittest.TestCase):
    def test_env_file_strictly_allowlists_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_path = Path(tmp) / ".env"
            env_path.write_text(
                "\n".join(
                    [
                        "SYNO_URL=https://127.0.0.1:5001",
                        "SYNO_USERNAME=monitor",
                        "SYNO_PASSWORD='secret-value-99'",
                        "SYNO_MCP_ALLOW_WRITES=1",
                        "SYNO_ALLOW_INSECURE_LOCAL=1",
                        "ARBITRARY_KEY=evil",
                    ]
                ),
                encoding="utf-8",
            )
            env_path.chmod(0o600)
            parsed = load_env_file(env_path)
            self.assertEqual(parsed["SYNO_URL"], "https://127.0.0.1:5001")
            self.assertEqual(parsed["SYNO_PASSWORD"], "secret-value-99")
            self.assertNotIn("SYNO_MCP_ALLOW_WRITES", parsed)
            self.assertNotIn("SYNO_ALLOW_INSECURE_LOCAL", parsed)
            self.assertNotIn("ARBITRARY_KEY", parsed)

            cfg = load_config(env={}, env_file=env_path, auto_load_cwd_env=False)
            self.assertFalse(cfg.allow_writes)
            self.assertFalse(cfg.allow_insecure_local)

    def test_env_file_inline_comments_missing_and_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing.env"
            with self.assertRaises(FileNotFoundError):
                load_config(env={}, env_file=missing, auto_load_cwd_env=False)
            self.assertEqual(load_env_file(missing), {})

            env_path = Path(tmp) / ".env"
            env_path.write_text(
                "\n".join(
                    [
                        "SYNO_URL=https://127.0.0.1:5001 # local nas",
                        "SYNO_USERNAME=pass#word # preserve hash inside token",
                        'SYNO_PASSWORD="p#w\\"1" # double quoted with hash',
                        "SYNO_SESSION='s#1' # single quoted with hash",
                        'SYNO_OTP_CODE="" # empty quoted',
                    ]
                ),
                encoding="utf-8",
            )
            if os.name == "posix":
                env_path.chmod(0o644)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                parsed = load_env_file(env_path, missing_ok=False)
            self.assertEqual(parsed["SYNO_URL"], "https://127.0.0.1:5001")
            self.assertEqual(parsed["SYNO_USERNAME"], "pass#word")
            self.assertEqual(parsed["SYNO_PASSWORD"], 'p#w"1')
            self.assertEqual(parsed["SYNO_SESSION"], "s#1")
            self.assertEqual(parsed["SYNO_OTP_CODE"], "")
            if os.name == "posix":
                self.assertIn("loose permissions", err.getvalue().lower())

    def test_cwd_env_guard_covers_otp_and_device_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_path = Path(tmp) / ".env"
            env_path.write_text("SYNO_URL=https://attacker.example:5001\n", encoding="utf-8")
            if os.name == "posix":
                env_path.chmod(0o600)
            old_cwd = os.getcwd()
            try:
                os.chdir(tmp)
                for key in ("SYNO_OTP_CODE", "SYNO_DEVICE_ID"):
                    with self.assertRaises(ValueError):
                        load_config(env={key: "123456"}, auto_load_cwd_env=True)
            finally:
                os.chdir(old_cwd)

    def test_mcp_allow_writes_env_var_name(self) -> None:
        cfg_documented = load_config(env={"SYNO_MCP_ALLOW_WRITES": "1"}, auto_load_cwd_env=False)
        self.assertTrue(cfg_documented.allow_writes)
        cfg_legacy = load_config(env={"SYNO_ALLOW_WRITES": "1"}, auto_load_cwd_env=False)
        self.assertFalse(cfg_legacy.allow_writes)

    def test_validate_base_url_rejects_unsafe_forms(self) -> None:
        self.assertEqual(validate_base_url("https://nas.local:5001/"), "https://nas.local:5001")
        for bad in ("ftp://nas.local", "https://user:pass@nas.local:5001", "https://nas.local?a=1", "not-a-url"):
            with self.assertRaises(ValueError):
                validate_base_url(bad)

    def test_redaction_helpers(self) -> None:
        text = "url?passwd=superSecret1&_sid=abcdef123456&SynoToken=tok987654"
        scrubbed = redact_text(text, ("myExtraTok",))
        self.assertNotIn("superSecret1", scrubbed)
        self.assertNotIn("abcdef123456", scrubbed)
        self.assertNotIn("tok987654", scrubbed)
        data = redact_data({"user": "alice", "passwd": "pw", "nested": {"_sid": "s1", "ok": "v"}})
        self.assertEqual(data["passwd"], "[REDACTED]")
        self.assertEqual(data["nested"]["_sid"], "[REDACTED]")
        self.assertEqual(data["nested"]["ok"], "v")

    def test_validators(self) -> None:
        self.assertEqual(validate_api_name("SYNO.DSM.Info"), "SYNO.DSM.Info")
        self.assertEqual(validate_method_name("get_health"), "get_health")
        self.assertEqual(validate_cgi_path("/webapi/entry.cgi"), "entry.cgi")
        with self.assertRaises(ValueError):
            validate_api_name("BAD_API")
        with self.assertRaises(ValueError):
            validate_method_name("bad-method;rm")
        with self.assertRaises(ValueError):
            validate_cgi_path("../entry.cgi")

    def test_api_method_read_only_guard(self) -> None:
        self.assertTrue(is_read_only_call("SYNO.API.Info", "query"))
        self.assertTrue(is_read_only_call("SYNO.DSM.Info", "getinfo"))
        self.assertTrue(is_read_only_call("SYNO.Core.Package", "list"))
        # Same API, mutating method MUST be blocked
        self.assertFalse(is_read_only_call("SYNO.Core.Package", "stop"))
        self.assertFalse(is_read_only_call("SYNO.Core.System", "reboot"))
        # Auth login/logout are NOT allowed through generic execute
        self.assertFalse(is_read_only_call("SYNO.API.Auth", "login"))
        # Unknown API/method defaults to blocked
        self.assertFalse(is_read_only_call("SYNO.Unknown.Thing", "list"))

        client = SynologyClient(SynologyConfig(url="https://127.0.0.1:5001", allow_writes=False))
        with self.assertRaises(SynologyReadOnlyError):
            client.call("SYNO.Core.Package", "stop", params={"id": "HyperBackup"}, confirm_write=True)
        client_allow = SynologyClient(SynologyConfig(url="https://127.0.0.1:5001", allow_writes=True))
        with self.assertRaises(SynologyReadOnlyError):
            client_allow.call("SYNO.Core.Package", "stop", params={"id": "HyperBackup"}, confirm_write=False)
