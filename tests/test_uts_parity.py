"""Comprehensive unit and CLI tests for `aar2uts uts-parity` (UP1xx-UP3xx, redaction, CSP HTML, exit 0/1/2)."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
from zipfile import ZipFile

from aar2uts import __version__, audit_uts_parity, run_uts_parity_to_dir
from aar2uts.uts_parity import (
    UTS_PARITY_HTML_CSP,
    render_uts_parity_html,
    render_uts_parity_markdown,
    render_uts_parity_text,
)
from tests.fixtures_builder import build_aar_bytes, build_elf_bytes

ROOT = Path(__file__).resolve().parents[1]


def _run_cli(*args: str, cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", "-m", "aar2uts", *args],
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    )


def _manifest_xml(pkg: str, permissions: list[str] | None = None) -> bytes:
    perm_lines = "".join(
        f'<uses-permission android:name="{perm}" />' for perm in (permissions or [])
    )
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{pkg}">'
        '<uses-sdk android:minSdkVersion="24" />'
        f"{perm_lines}"
        "</manifest>"
    ).encode("utf-8")


def _build_har_tgz(members: dict[str, bytes]) -> bytes:
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tf:
        for name, data in sorted(members.items()):
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))
    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, mtime=0) as gz:
        gz.write(tar_buf.getvalue())
    return gz_buf.getvalue()


def _build_har_zip(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with ZipFile(buf, "w") as zf:
        for name, data in sorted(members.items()):
            zf.writestr(name, data)
    return buf.getvalue()


def _dir_snapshot(root: Path) -> dict[str, str]:
    return {
        p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


class UtsParityTest(unittest.TestCase):
    def test_version_is_0_6_0(self) -> None:
        self.assertEqual(__version__, "0.6.0")
        proc = _run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("0.6.0", proc.stdout)
        self.assertNotIn("preview", proc.stdout)

    def test_bundled_synthetic_drift_and_clean_fixtures_and_readonly_guarantee(self) -> None:
        drift_dir = ROOT / "examples" / "uts-dual-drift"
        clean_dir = ROOT / "examples" / "uts-dual-clean"
        self.assertTrue(drift_dir.is_dir())
        self.assertTrue(clean_dir.is_dir())

        drift_before = _dir_snapshot(drift_dir)
        clean_before = _dir_snapshot(clean_dir)

        with tempfile.TemporaryDirectory(prefix="aar2uts-up-fixtures-") as tmp:
            out_dir = Path(tmp) / "parity-out"
            proc_drift = _run_cli(
                "uts-parity",
                str(drift_dir),
                "--require-harmony",
                "--out",
                str(out_dir),
                "--json",
            )
            self.assertEqual(proc_drift.returncode, 1, proc_drift.stderr)
            self.assertEqual(proc_drift.stderr, "")
            report_drift = json.loads(proc_drift.stdout)
            self.assertEqual(report_drift["tool"], "aar2uts")
            self.assertEqual(report_drift["command"], "uts-parity")
            self.assertEqual(report_drift["status"], "fail")
            self.assertEqual(report_drift["exit_code"], 1)
            for rule in ("UP101", "UP102", "UP201", "UP202", "UP301", "UP302"):
                self.assertGreater(
                    report_drift["summary"]["by_rule"][rule],
                    0,
                    f"Expected {rule} finding in bundled drift fixture",
                )
            self.assertTrue((out_dir / "uts-parity-report.json").is_file())
            self.assertTrue((out_dir / "uts-parity-report.md").is_file())
            self.assertTrue((out_dir / "uts-parity-report.html").is_file())

            # Create-only refusal when --out already exists -> exit 2
            proc_dup = _run_cli("uts-parity", str(drift_dir), "--out", str(out_dir))
            self.assertEqual(proc_dup.returncode, 2)
            self.assertEqual(proc_dup.stdout, "")
            err_payload = json.loads(proc_dup.stderr)
            self.assertEqual(err_payload["error"]["code"], "E_OUTPUT_EXISTS")

        proc_clean = _run_cli("uts-parity", str(clean_dir), "--require-harmony", "--json")
        self.assertEqual(proc_clean.returncode, 0, proc_clean.stderr)
        self.assertEqual(proc_clean.stderr, "")
        report_clean = json.loads(proc_clean.stdout)
        self.assertEqual(report_clean["status"], "pass")
        self.assertEqual(report_clean["exit_code"], 0)
        self.assertEqual(report_clean["findings"], [])
        self.assertEqual(report_clean["native_abi_audit"]["android_status"], "pass")
        self.assertEqual(report_clean["native_abi_audit"]["harmony_status"], "pass")

        self.assertEqual(drift_before, _dir_snapshot(drift_dir))
        self.assertEqual(clean_before, _dir_snapshot(clean_dir))

    def test_up101_and_up102_exports_const_functions_and_contract_drifts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-up-1xx-") as tmp:
            plugin = Path(tmp) / "my-plugin"
            (plugin / "utssdk/app-android").mkdir(parents=True)
            (plugin / "utssdk/app-harmony").mkdir(parents=True)
            (plugin / "utssdk/interface.uts").write_text(
                "export const ERR_TIMEOUT: number = 9020001\n"
                "export interface ConnectOptions { host: string }\n"
                "export declare function connect(opts: ConnectOptions, retry?: boolean): Promise<boolean>\n"
                "export declare function disconnect(): void\n",
                encoding="utf-8",
            )
            (plugin / "utssdk/app-android/index.uts").write_text(
                "import { ERR_TIMEOUT, ConnectOptions } from '../interface.uts'\n"
                "export { ERR_TIMEOUT }\n"
                "export const connect = async (opts: ConnectOptions, retry: boolean = false): Promise<boolean> => {\n"
                "  if (!opts.host) {\n"
                "    throw new UniError('my-plugin', ERR_TIMEOUT, 'missing host')\n"
                "  }\n"
                "  return retry || true\n"
                "}\n"
                "export function disconnect(): void {}\n"
                "export function androidOnlyHelper(): void {}\n",
                encoding="utf-8",
            )
            (plugin / "utssdk/app-harmony/index.uts").write_text(
                "import { ConnectOptions } from '../interface.uts'\n"
                "export function connect(opts: ConnectOptions, retry: boolean): boolean {\n"
                "  return opts.host.length > 0 && retry\n"
                "}\n",
                encoding="utf-8",
            )

            report = audit_uts_parity(plugin, require_harmony=True)
            self.assertEqual(report["exit_code"], 1)
            by_rule = report["summary"]["by_rule"]
            # Missing disconnect, ERR_TIMEOUT, androidOnlyHelper on harmony -> UP101
            self.assertGreaterEqual(by_rule["UP101"], 3)
            # connect: async vs sync, required params 1 vs 2, missing error-code handling -> UP102
            self.assertGreaterEqual(by_rule["UP102"], 3)
            self.assertIn("disconnect", report["contract_parity"]["missing_in_harmony"])
            self.assertIn("androidOnlyHelper", report["contract_parity"]["missing_in_harmony"])

    def test_require_harmony_flag_gating_android_only_plugin(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-up-req-hm-") as tmp:
            plugin = Path(tmp) / "android-only"
            (plugin / "utssdk/app-android").mkdir(parents=True)
            (plugin / "utssdk/interface.uts").write_text(
                "export declare function ping(): string\n",
                encoding="utf-8",
            )
            (plugin / "utssdk/app-android/index.uts").write_text(
                "export function ping(): string { return 'pong' }\n",
                encoding="utf-8",
            )
            (plugin / "utssdk/app-android/AndroidManifest.xml").write_bytes(
                _manifest_xml("com.example.ping", ["android.permission.CAMERA"])
            )

            # Without --require-harmony: Android-side passes cleanly.
            res_opt = audit_uts_parity(plugin, require_harmony=False)
            self.assertEqual(res_opt["exit_code"], 0, res_opt["findings"])
            self.assertEqual(res_opt["native_abi_audit"]["harmony_status"], "not_present")

            # With --require-harmony: missing app-harmony fails with UP101 + UP201.
            res_req = audit_uts_parity(plugin, require_harmony=True)
            self.assertEqual(res_req["exit_code"], 1)
            rules = {f["rule_id"] for f in res_req["findings"]}
            self.assertIn("UP101", rules)
            self.assertIn("UP201", rules)

    def test_up201_and_up202_config_json_and_json5_comments_permissions(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-up-2xx-") as tmp:
            # Test direct utssdk_dir layout too (passing utssdk/ directly)
            utssdk = Path(tmp) / "utssdk"
            (utssdk / "app-android").mkdir(parents=True)
            (utssdk / "app-harmony").mkdir(parents=True)
            (utssdk / "interface.uts").write_text("export declare function record(): void\n", encoding="utf-8")
            (utssdk / "app-android/index.uts").write_text("export function record(): void {}\n", encoding="utf-8")
            (utssdk / "app-harmony/index.uts").write_text("export function record(): void {}\n", encoding="utf-8")

            # Android permissions via config.json XML strings
            (utssdk / "app-android/config.json").write_text(
                json.dumps({
                    "dependencies": [],
                    "permissions": [
                        '<uses-permission android:name="android.permission.RECORD_AUDIO"/>',
                        "android.permission.READ_MEDIA_IMAGES",
                    ],
                }),
                encoding="utf-8",
            )
            # HarmonyOS module.json5 with comments, single quotes, unquoted keys, trailing commas
            (utssdk / "app-harmony/module.json5").write_text(
                "{\n"
                "  /* Block comment */\n"
                "  module: {\n"
                "    name: 'recorder',\n"
                "    requestPermissions: [\n"
                "      {\n"
                "        name: 'ohos.permission.MICROPHONE',\n"
                "        reason: '$string:mic_reason',\n"
                "        usedScene: { abilities: [], when: 'invalid' },\n"
                "      },\n"
                "    ],\n"
                "  },\n"
                "}\n",
                encoding="utf-8",
            )

            report = audit_uts_parity(utssdk)
            self.assertEqual(report["inputs"]["layout"], "utssdk_dir")
            self.assertEqual(report["exit_code"], 1)
            # Storage/Media missing on HarmonyOS -> UP201; MICROPHONE has invalid usedScene -> UP202
            self.assertEqual(report["summary"]["by_rule"]["UP201"], 1)
            self.assertEqual(report["summary"]["by_rule"]["UP202"], 1)

    def test_up301_and_up302_zip_har_unpacked_so_and_android_16k(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-up-3xx-") as tmp:
            plugin = Path(tmp) / "native-plugin"
            (plugin / "utssdk/app-android/libs/arm64-v8a").mkdir(parents=True)
            (plugin / "utssdk/app-harmony/libs").mkdir(parents=True)
            (plugin / "utssdk/interface.uts").write_text("export declare function init(): void\n", encoding="utf-8")
            (plugin / "utssdk/app-android/index.uts").write_text("export function init(): void {}\n", encoding="utf-8")
            (plugin / "utssdk/app-harmony/index.uts").write_text("export function init(): void {}\n", encoding="utf-8")

            # Standalone Android .so with 4KB alignment -> UP301
            (plugin / "utssdk/app-android/libs/arm64-v8a/libcore.so").write_bytes(
                build_elf_bytes(elf_class=64, e_machine=183, pt_load_aligns=[4096])
            )
            # ZIP-packaged HarmonyOS .har containing both arm64-v8a and bloated x86_64 -> UP302 for x86_64
            (plugin / "utssdk/app-harmony/libs/core.har").write_bytes(
                _build_har_zip({
                    "libs/arm64-v8a/libcore.so": build_elf_bytes(elf_class=64, e_machine=183, pt_load_aligns=[16384]),
                    "libs/x86_64/libcore.so": build_elf_bytes(elf_class=64, e_machine=62, pt_load_aligns=[16384]),
                })
            )

            report = audit_uts_parity(plugin)
            self.assertEqual(report["exit_code"], 1)
            self.assertEqual(report["summary"]["by_rule"]["UP301"], 1)
            self.assertEqual(report["summary"]["by_rule"]["UP302"], 1)
            self.assertIn("x86_64", report["native_abi_audit"]["legacy_harmony_abis"])

            # Now test clean unpacked HarmonyOS arm64-v8a .so + 16KB Android .so -> PASS (exit 0)
            (plugin / "utssdk/app-android/libs/arm64-v8a/libcore.so").write_bytes(
                build_elf_bytes(elf_class=64, e_machine=183, pt_load_aligns=[16384])
            )
            (plugin / "utssdk/app-harmony/libs/core.har").unlink()
            (plugin / "utssdk/app-harmony/libs/arm64-v8a").mkdir(parents=True)
            (plugin / "utssdk/app-harmony/libs/arm64-v8a/libcore.so").write_bytes(
                build_elf_bytes(elf_class=64, e_machine=183, pt_load_aligns=[16384])
            )
            clean_report = audit_uts_parity(plugin)
            self.assertEqual(clean_report["exit_code"], 0, clean_report["findings"])
            self.assertEqual(clean_report["native_abi_audit"]["android_arm64_count"], 1)
            self.assertEqual(clean_report["native_abi_audit"]["harmony_arm64_count"], 1)

    def test_all_output_formats_and_redaction_and_csp_html_escaping(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-up-fmt-") as tmp:
            root = Path(tmp)
            # Name plugin with XSS characters and secret token to test escaping & redaction.
            plugin = root / "plugin-sk-secretToken999999"
            (plugin / "utssdk/app-android").mkdir(parents=True)
            (plugin / "utssdk/app-harmony").mkdir(parents=True)
            (plugin / "utssdk/interface.uts").write_text(
                "export declare function scan(): Promise<string>\n",
                encoding="utf-8",
            )
            (plugin / "utssdk/app-android/index.uts").write_text(
                "export async function scan(): Promise<string> { return 'ok' }\n",
                encoding="utf-8",
            )
            (plugin / "utssdk/app-harmony/index.uts").write_text(
                "// missing scan -> UP101\n",
                encoding="utf-8",
            )
            (plugin / "utssdk/app-android/AndroidManifest.xml").write_bytes(
                _manifest_xml("com.example.xss", ["android.permission.CAMERA"])
            )
            (plugin / "utssdk/app-harmony/module.json5").write_text(
                '{"module": {"requestPermissions": [{"name": "ohos.permission.CAMERA", "reason": "<script>alert(1)</script> C:\\\\Users\\\\Alice\\\\key ghp_secretToken123456"}]}}\n',
                encoding="utf-8",
            )

            for fmt, needle in (
                ("text", "Verdict:     FAIL"),
                ("json", '"command": "uts-parity"'),
                ("markdown", "# uni-app x Dual-Platform UTS Parity Report"),
                ("html", UTS_PARITY_HTML_CSP),
            ):
                proc = _run_cli("uts-parity", str(plugin), "--format", fmt)
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertIn(needle, proc.stdout)
                self.assertNotIn("sk-secretToken999999", proc.stdout)
                self.assertNotIn("ghp_secretToken123456", proc.stdout)
                self.assertNotIn("C:\\Users\\Alice", proc.stdout)
                if fmt == "html":
                    self.assertNotIn("<script>", proc.stdout)

            # Verify --out writes all three files with redaction & CSP
            out_dir = root / "out-redacted"
            run_uts_parity_to_dir(plugin, output_dir=out_dir)
            html_text = (out_dir / "uts-parity-report.html").read_text(encoding="utf-8")
            md_text = (out_dir / "uts-parity-report.md").read_text(encoding="utf-8")
            json_text = (out_dir / "uts-parity-report.json").read_text(encoding="utf-8")
            for blob in (html_text, md_text, json_text):
                self.assertNotIn("sk-secretToken999999", blob)
            self.assertIn("<REDACTED_SECRET>", md_text)
            self.assertIn("<REDACTED_SECRET>", json_text)
            self.assertIn("&lt;REDACTED_SECRET&gt;", html_text)
            self.assertIn("script-src 'none'", html_text)
            self.assertNotIn("<script>", html_text)

    def test_exit_2_unable_invalid_dir_symlink_and_out_conflicts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-up-exit2-") as tmp:
            root = Path(tmp)

            # 1. Missing directory -> exit 2 with redacted stderr JSON
            missing = root / "C_Users_fake_missing"
            proc_missing = _run_cli("uts-parity", str(missing))
            self.assertEqual(proc_missing.returncode, 2)
            self.assertEqual(proc_missing.stdout, "")
            self.assertEqual(json.loads(proc_missing.stderr)["error"]["code"], "E_NOT_FOUND")

            # 2. Empty directory (not a UTS plugin) -> exit 2
            empty_dir = root / "not-a-plugin"
            empty_dir.mkdir()
            proc_empty = _run_cli("uts-parity", str(empty_dir))
            self.assertEqual(proc_empty.returncode, 2)
            self.assertEqual(json.loads(proc_empty.stderr)["error"]["code"], "E_NOT_FOUND")

            # 3. Conflicting --json and --format html -> exit 2
            proc_conflict = _run_cli("uts-parity", str(ROOT / "examples/uts-dual-clean"), "--json", "--format", "html")
            self.assertEqual(proc_conflict.returncode, 2)
            self.assertEqual(json.loads(proc_conflict.stderr)["error"]["code"], "E_ARGUMENT")

            # 4. --out inside plugin_dir -> exit 2
            plugin = root / "p1"
            (plugin / "utssdk/app-android").mkdir(parents=True)
            (plugin / "utssdk/app-android/index.uts").write_text("export function ok(): void {}\n", encoding="utf-8")
            proc_inside = _run_cli("uts-parity", str(plugin), "--out", str(plugin / "sub-out"))
            self.assertEqual(proc_inside.returncode, 2)
            self.assertEqual(json.loads(proc_inside.stderr)["error"]["code"], "E_ARGUMENT")

            # 5. Symlink refusal (both mocked deterministic check and real OS symlink when permitted)
            with mock.patch.object(Path, "is_symlink", return_value=True):
                with self.assertRaises(Exception) as ctx:
                    audit_uts_parity(plugin)
                self.assertIn("Refusing symlink", str(ctx.exception))

            outside = root / "outside.uts"
            outside.write_text("export function leaked(): void {}\n", encoding="utf-8")
            link_path = plugin / "utssdk/app-android/linked.uts"
            try:
                os.symlink(outside, link_path)
            except (OSError, NotImplementedError):
                pass
            else:
                proc_sym = _run_cli("uts-parity", str(plugin))
                self.assertEqual(proc_sym.returncode, 2)
                self.assertEqual(json.loads(proc_sym.stderr)["error"]["code"], "E_ARGUMENT")
                link_path.unlink()

            # 6. Corrupt .har archive -> exit 2 (E_ARCHIVE)
            (plugin / "utssdk/app-harmony/libs").mkdir(parents=True)
            (plugin / "utssdk/app-harmony/index.uts").write_text("export function ok(): void {}\n", encoding="utf-8")
            (plugin / "utssdk/app-harmony/libs/broken.har").write_bytes(b"not-a-valid-tar-or-zip")
            proc_bad_har = _run_cli("uts-parity", str(plugin))
            self.assertEqual(proc_bad_har.returncode, 2)
            self.assertEqual(json.loads(proc_bad_har.stderr)["error"]["code"], "E_ARCHIVE")

    def test_demo_script_runs_offline_cleanly_and_matches_transcript(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", "examples/run_uts_parity_demo.py"],
            cwd=ROOT,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("[exit_code=1]", proc.stdout)
        self.assertIn("[exit_code=0]", proc.stdout)
        self.assertIn("[exit_code=2]", proc.stdout)
        transcript_path = ROOT / "docs/assets/uts-parity-transcript.txt"
        self.assertTrue(transcript_path.is_file())
        self.assertEqual(proc.stdout.replace("\r\n", "\n"), transcript_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
