"""Contract tests for optional read-only MCP adapter (works without mcp installed)."""

from __future__ import annotations

import asyncio
from contextlib import redirect_stderr
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from aar2uts.classfile import ACC_ABSTRACT, ACC_INTERFACE, ACC_PUBLIC
from aar2uts.elf_check import STB_GLOBAL, STT_FUNC, STV_DEFAULT
import server
from tests.fixtures_builder import build_aar_bytes, build_class_bytes, build_elf_bytes

ROOT = Path(__file__).resolve().parents[1]


def _make_fixture_aar(align: int) -> bytes:
    manifest = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.mcp">'
        b'<uses-sdk android:minSdkVersion="23" />'
        b"</manifest>"
    )
    listener = build_class_bytes(
        "com/example/mcp/McpListener",
        access_flags=ACC_PUBLIC | ACC_INTERFACE | ACC_ABSTRACT,
        methods=[{"name": "onData", "descriptor": "(Ljava/lang/String;)V", "flags": ACC_PUBLIC | ACC_ABSTRACT}],
    )
    return build_aar_bytes(
        manifest_bytes=manifest,
        classes={"com/example/mcp/McpListener.class": listener},
        native_libs={
            "jni/arm64-v8a/libmcp.so": build_elf_bytes(elf_class=64, e_machine=183, pt_load_aligns=[align])
        },
    )


class McpContractTest(unittest.TestCase):
    def test_static_tool_contract_and_read_only_annotations(self) -> None:
        contract = server.get_tool_contract()
        self.assertEqual(contract["name"], "aar2uts_inspect")
        self.assertEqual(contract["annotations"], {"read_only_hint": True, "open_world_hint": False})
        schema = contract["input_schema"]
        self.assertEqual(set(schema["properties"]), {"archive_path"})
        self.assertEqual(schema["required"], ["archive_path"])
        self.assertFalse(schema["additionalProperties"])

        up_contract = server.get_upgrade_tool_contract()
        self.assertEqual(up_contract["name"], "aar2uts_upgrade_audit")
        self.assertEqual(up_contract["annotations"], {"read_only_hint": True, "open_world_hint": False})
        up_schema = up_contract["input_schema"]
        self.assertEqual(
            set(up_schema["properties"]),
            {"old_archive", "new_archive", "allow_permission_additions"},
        )
        self.assertEqual(up_schema["required"], ["old_archive", "new_archive"])
        self.assertFalse(up_schema["additionalProperties"])

        hm_contract = server.get_harmony_tool_contract()
        self.assertEqual(hm_contract["name"], "aar2uts_harmony_audit")
        self.assertEqual(hm_contract["annotations"], {"read_only_hint": True, "open_world_hint": False})
        hm_schema = hm_contract["input_schema"]
        self.assertEqual(
            set(hm_schema["properties"]),
            {"archive_path", "plugin_dir", "native_src", "fail_on"},
        )
        self.assertEqual(hm_schema["required"], ["archive_path"])
        self.assertFalse(hm_schema["additionalProperties"])

    def test_cli_parity_and_read_only_behavior(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-mcp-") as tmp:
            cwd = Path(tmp)
            pass_aar = cwd / "pass16k.aar"
            fail_aar = cwd / "fail4k.aar"
            switch_aar = cwd / "--switch.aar"
            corrupt_aar = cwd / "broken.aar"
            pass_aar.write_bytes(_make_fixture_aar(16384))
            fail_aar.write_bytes(_make_fixture_aar(4096))
            switch_aar.write_bytes(_make_fixture_aar(16384))
            corrupt_aar.write_bytes(b"corrupt")

            before = {
                p: hashlib.sha256(p.read_bytes()).hexdigest()
                for p in (pass_aar, fail_aar, switch_aar, corrupt_aar)
            }

            cases = [
                (str(pass_aar), 0, "pass"),
                (str(fail_aar), 1, "fail"),
                (str(switch_aar), 0, "pass"),
                (str(corrupt_aar), 2, "error"),
                (str(cwd / "missing.aar"), 2, "error"),
            ]
            for path_str, expected_code, expected_status in cases:
                with self.subTest(path=path_str):
                    res = server.aar2uts_inspect(path_str)
                    self.assertEqual(res.exit_code, expected_code)
                    self.assertEqual(res.report["status"], expected_status)

                    direct = subprocess.run(
                        [sys.executable, "-B", "-m", "aar2uts", "inspect", "--", path_str],
                        cwd=ROOT,
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                    )
                    self.assertEqual(direct.returncode, expected_code)
                    stream = direct.stdout if expected_code in (0, 1) else direct.stderr
                    self.assertEqual(res.report, json.loads(stream))

            self.assertEqual(
                before,
                {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in before},
            )

    def test_upgrade_audit_mcp_parity_and_read_only_behavior(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-mcp-up-") as tmp:
            cwd = Path(tmp)
            old_aar = cwd / "old.aar"
            new_ok = cwd / "new_ok.aar"
            new_4k = cwd / "new_4k.aar"
            old_aar.write_bytes(_make_fixture_aar(16384))
            new_ok.write_bytes(_make_fixture_aar(16384))
            new_4k.write_bytes(_make_fixture_aar(4096))

            files_before = sorted(p.name for p in cwd.iterdir())
            res_ok = server.aar2uts_upgrade_audit(str(old_aar), str(new_ok))
            self.assertEqual(res_ok.exit_code, 0)
            self.assertEqual(res_ok.report["status"], "compatible")

            res_brk = server.aar2uts_upgrade_audit(str(old_aar), str(new_4k))
            self.assertEqual(res_brk.exit_code, 1)
            self.assertEqual(res_brk.report["status"], "breaking")

            out_cli = cwd / "cli-out"
            cli_proc = subprocess.run(
                [sys.executable, "-B", "-m", "aar2uts", "upgrade", "--out", str(out_cli), "--", str(old_aar), str(new_4k)],
                cwd=ROOT,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
            )
            self.assertEqual(cli_proc.returncode, 1)
            self.assertEqual(res_brk.report, json.loads(cli_proc.stdout))

            res_err = server.aar2uts_upgrade_audit(str(old_aar), str(cwd / "missing.aar"))
            self.assertEqual(res_err.exit_code, 2)
            self.assertEqual(res_err.report["status"], "error")

            # Verify upgrade audit did not write files outside explicit CLI out_cli
            self.assertEqual(sorted(p.name for p in cwd.iterdir()), sorted([*files_before, "cli-out"]))

    def test_harmony_audit_mcp_parity_and_read_only_behavior(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-mcp-hm-") as tmp:
            cwd = Path(tmp)
            pure_aar = cwd / "pure.aar"
            pure_aar.write_bytes(
                build_aar_bytes(
                    manifest_bytes=b'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.mcp"><uses-sdk android:minSdkVersion="23"/></manifest>',
                    classes={
                        "com/example/mcp/McpListener.class": build_class_bytes(
                            "com/example/mcp/McpListener",
                            access_flags=ACC_PUBLIC | ACC_INTERFACE | ACC_ABSTRACT,
                            methods=[{"name": "onData", "descriptor": "(Ljava/lang/String;)V", "flags": ACC_PUBLIC | ACC_ABSTRACT}],
                        )
                    },
                )
            )
            jni_aar = cwd / "jni.aar"
            jni_aar.write_bytes(
                build_aar_bytes(
                    manifest_bytes=b'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.mcp"><uses-sdk android:minSdkVersion="23"/></manifest>',
                    native_libs={
                        "jni/arm64-v8a/libmcp.so": build_elf_bytes(
                            elf_class=64,
                            e_machine=183,
                            pt_load_aligns=[16384],
                            symbols=[("JNI_OnLoad", STB_GLOBAL, STT_FUNC, STV_DEFAULT, 1)],
                        )
                    },
                )
            )
            files_before = sorted(p.name for p in cwd.iterdir())

            res_pass = server.aar2uts_harmony_audit(str(pure_aar))
            self.assertEqual(res_pass.exit_code, 0)
            self.assertEqual(res_pass.report["status"], "pass")

            res_fail = server.aar2uts_harmony_audit(str(jni_aar))
            self.assertEqual(res_fail.exit_code, 1)
            self.assertEqual(res_fail.report["status"], "fail")

            cli_proc = subprocess.run(
                [sys.executable, "-B", "-m", "aar2uts", "harmony-audit", "--format", "json", "--", str(jni_aar)],
                cwd=ROOT,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
            )
            self.assertEqual(cli_proc.returncode, 1)
            self.assertEqual(res_fail.report, json.loads(cli_proc.stdout))

            res_err = server.aar2uts_harmony_audit(str(cwd / "missing.aar"))
            self.assertEqual(res_err.exit_code, 2)
            self.assertEqual(res_err.report["status"], "error")

            with self.assertRaisesRegex(server.ToolError, "fail_on must be"):
                server.aar2uts_harmony_audit(str(pure_aar), fail_on="invalid")

            # Strictly read-only: zero files created
            self.assertEqual(sorted(p.name for p in cwd.iterdir()), files_before)

    def test_launch_and_protocol_errors_raise_tool_error(self) -> None:
        with patch.object(server.subprocess, "run", side_effect=OSError("launch denied")):
            with self.assertRaisesRegex(server.ToolError, "Could not start aar2uts CLI: launch denied"):
                server.aar2uts_inspect("sample.aar")

        fake_bad_json = subprocess.CompletedProcess(
            args=["python"], returncode=0, stdout=b"not-json", stderr=b""
        )
        with patch.object(server.subprocess, "run", return_value=fake_bad_json):
            with self.assertRaisesRegex(server.ToolError, "did not return valid JSON"):
                server.aar2uts_inspect("sample.aar")

        fake_bad_code = subprocess.CompletedProcess(
            args=["python"], returncode=3, stdout=b"{}", stderr=b""
        )
        with patch.object(server.subprocess, "run", return_value=fake_bad_code):
            with self.assertRaisesRegex(server.ToolError, "Unexpected aar2uts CLI exit code 3"):
                server.aar2uts_inspect("sample.aar")

    def test_main_without_mcp_returns_2_cleanly(self) -> None:
        buf = io.StringIO()
        with patch.object(server, "HAS_MCP", False), patch.object(server, "mcp", None):
            with redirect_stderr(buf):
                self.assertEqual(server.main(), 2)
        self.assertIn("requirements-mcp.txt", buf.getvalue())


@unittest.skipUnless(server.HAS_MCP, "optional mcp package not installed")
class McpStdioRoundTripTest(unittest.IsolatedAsyncioTestCase):
    async def test_stdio_client_lists_and_calls_aar2uts_inspect(self) -> None:
        from mcp import Client, StdioServerParameters

        with tempfile.TemporaryDirectory(prefix="aar2uts-mcp-stdio-") as tmp:
            cwd = Path(tmp)
            (cwd / "--demo.aar").write_bytes(_make_fixture_aar(16384))
            (cwd / "bad4k.aar").write_bytes(_make_fixture_aar(4096))

            client = Client(
                StdioServerParameters(
                    command=sys.executable,
                    args=["-B", str(ROOT / "server.py")],
                    cwd=cwd,
                )
            )
            async with client:
                tools = (await client.list_tools()).tools
                self.assertEqual(
                    sorted(t.name for t in tools),
                    ["aar2uts_harmony_audit", "aar2uts_inspect", "aar2uts_upgrade_audit"],
                )
                for tool in tools:
                    self.assertTrue(tool.annotations.read_only_hint)
                    self.assertFalse(tool.annotations.open_world_hint)

                res_hm = await client.call_tool("aar2uts_harmony_audit", {"archive_path": "--demo.aar"})
                self.assertFalse(res_hm.is_error, res_hm.content)
                self.assertEqual(res_hm.structured_content["exit_code"], 0)
                self.assertEqual(res_hm.structured_content["report"]["status"], "pass")

                res_ok = await client.call_tool("aar2uts_inspect", {"archive_path": "--demo.aar"})
                self.assertFalse(res_ok.is_error, res_ok.content)
                self.assertEqual(res_ok.structured_content["exit_code"], 0)
                self.assertEqual(res_ok.structured_content["report"]["status"], "pass")

                res_up = await client.call_tool(
                    "aar2uts_upgrade_audit",
                    {"old_archive": "--demo.aar", "new_archive": "bad4k.aar"},
                )
                self.assertFalse(res_up.is_error, res_up.content)
                self.assertEqual(res_up.structured_content["exit_code"], 1)
                self.assertEqual(res_up.structured_content["report"]["status"], "breaking")

                res_fail = await client.call_tool("aar2uts_inspect", {"archive_path": "bad4k.aar"})
                self.assertFalse(res_fail.is_error, res_fail.content)
                self.assertEqual(res_fail.structured_content["exit_code"], 1)
                self.assertEqual(res_fail.structured_content["report"]["status"], "fail")

                res_null = await client.call_tool("aar2uts_inspect", {"archive_path": "\0"})
                self.assertTrue(res_null.is_error)


if __name__ == "__main__":
    unittest.main()
