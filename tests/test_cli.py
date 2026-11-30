"""CLI subprocess acceptance tests for python -m aar2uts."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from aar2uts.classfile import ACC_ABSTRACT, ACC_INTERFACE, ACC_PUBLIC
from tests.fixtures_builder import build_aar_bytes, build_class_bytes, build_elf_bytes, build_jar_bytes

ROOT = Path(__file__).resolve().parents[1]


def _run_cli(*args: str, cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", "-m", "aar2uts", *args],
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    )


class CliTest(unittest.TestCase):
    def _make_demo_aar(self, align: int | None) -> bytes:
        manifest = (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.cli">'
            b'<uses-sdk android:minSdkVersion="23" />'
            b'<uses-permission android:name="android.permission.INTERNET" />'
            b"</manifest>"
        )
        listener = build_class_bytes(
            "com/example/cli/EventListener",
            access_flags=ACC_PUBLIC | ACC_INTERFACE | ACC_ABSTRACT,
            methods=[{"name": "onEvent", "descriptor": "(Ljava/lang/String;)V", "flags": ACC_PUBLIC | ACC_ABSTRACT}],
        )
        client = build_class_bytes(
            "com/example/cli/Client",
            methods=[
                {"name": "<init>", "descriptor": "()V", "flags": ACC_PUBLIC},
                {"name": "register", "descriptor": "(Lcom/example/cli/EventListener;)Z", "flags": ACC_PUBLIC},
            ],
        )
        libs = (
            {"jni/arm64-v8a/libdemo.so": build_elf_bytes(elf_class=64, e_machine=183, pt_load_aligns=[align])}
            if align is not None
            else {}
        )
        return build_aar_bytes(
            manifest_bytes=manifest,
            classes={
                "com/example/cli/EventListener.class": listener,
                "com/example/cli/Client.class": client,
            },
            native_libs=libs,
        )

    def test_inspect_exit_0_pass_and_no_64bit_and_jar(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-cli-") as tmp:
            root = Path(tmp)
            pass_aar = root / "pass16k.aar"
            pass_aar.write_bytes(self._make_demo_aar(16384))
            proc = _run_cli("inspect", str(pass_aar))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stderr, "")
            report = json.loads(proc.stdout)
            self.assertEqual(report["status"], "pass")
            self.assertEqual(report["native_libs"]["status"], "pass")
            self.assertEqual(report["manifest"]["permissions"], ["android.permission.INTERNET"])

            java_only_aar = root / "javaonly.aar"
            java_only_aar.write_bytes(self._make_demo_aar(None))
            proc_no_native = _run_cli("inspect", str(java_only_aar))
            self.assertEqual(proc_no_native.returncode, 0, proc_no_native.stderr)
            rep_no_native = json.loads(proc_no_native.stdout)
            self.assertEqual(rep_no_native["status"], "pass")
            self.assertEqual(rep_no_native["native_libs"]["status"], "no_64bit_native_libs")
            self.assertEqual(rep_no_native["native_libs"]["elf64_count"], 0)

            jar_path = root / "pure.jar"
            jar_path.write_bytes(
                build_jar_bytes({
                    "com/example/cli/Helper.class": build_class_bytes(
                        "com/example/cli/Helper",
                        methods=[{"name": "ping", "descriptor": "()Ljava/lang/String;", "flags": ACC_PUBLIC}],
                    )
                })
            )
            proc_jar = _run_cli("inspect", str(jar_path))
            self.assertEqual(proc_jar.returncode, 0, proc_jar.stderr)
            rep_jar = json.loads(proc_jar.stdout)
            self.assertFalse(rep_jar["manifest"]["present"])
            self.assertEqual(rep_jar["summary"]["public_class_count"], 1)

    def test_inspect_exit_1_on_4k_elf64(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-cli-fail-") as tmp:
            fail_aar = Path(tmp) / "fail4k.aar"
            fail_aar.write_bytes(self._make_demo_aar(4096))
            proc = _run_cli("inspect", str(fail_aar))
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self.assertEqual(proc.stderr, "")
            report = json.loads(proc.stdout)
            self.assertEqual(report["status"], "fail")
            self.assertEqual(report["native_libs"]["status"], "fail")
            self.assertEqual(report["native_libs"]["failing_elf64_entries"], ["jni/arm64-v8a/libdemo.so"])

    def test_inspect_exit_2_on_invalid_inputs_and_zip_slip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-cli-inv-") as tmp:
            root = Path(tmp)
            corrupt = root / "corrupt.aar"
            corrupt.write_bytes(b"not a zip archive")
            no_manifest = root / "missing_manifest.aar"
            no_manifest.write_bytes(build_jar_bytes({"a.txt": b"hi"}))
            wrong_ext = root / "notes.txt"
            wrong_ext.write_bytes(b"hello")
            zip_slip = root / "slip.aar"
            zip_slip.write_bytes(build_jar_bytes({"../evil.txt": b"x", "AndroidManifest.xml": b"<manifest/>"}))

            for args in (
                ("inspect", str(root / "does-not-exist.aar")),
                ("inspect", str(root)),
                ("inspect", str(corrupt)),
                ("inspect", str(no_manifest)),
                ("inspect", str(wrong_ext)),
                ("inspect", str(zip_slip)),
                ("unknowncmd",),
            ):
                with self.subTest(args=args):
                    proc = _run_cli(*args)
                    self.assertEqual(proc.returncode, 2)
                    self.assertEqual(proc.stdout, "")
                    err = json.loads(proc.stderr)
                    self.assertEqual(err["status"], "error")
                    self.assertIn("code", err["error"])

    def test_generate_and_refuse_overwrite_via_cli(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-cli-gen-") as tmp:
            root = Path(tmp)
            aar_path = root / "--switch-like.aar"
            aar_path.write_bytes(self._make_demo_aar(16384))
            out_dir = root / "out-plugin"

            proc_inspect = _run_cli("inspect", "--", str(aar_path))
            self.assertEqual(proc_inspect.returncode, 0, proc_inspect.stderr)

            proc_gen = _run_cli("generate", "--out", str(out_dir), "--plugin-id", "my-plugin", "--", str(aar_path))
            self.assertEqual(proc_gen.returncode, 0, proc_gen.stderr)
            self.assertEqual(proc_gen.stderr, "")
            gen_rep = json.loads(proc_gen.stdout)
            self.assertEqual(gen_rep["status"], "generated")
            self.assertTrue((out_dir / "utssdk/app-android/index.uts").is_file())

            proc_dup = _run_cli("generate", "--out", str(out_dir), "--", str(aar_path))
            self.assertEqual(proc_dup.returncode, 2)
            self.assertEqual(proc_dup.stdout, "")
            dup_err = json.loads(proc_dup.stderr)
            self.assertEqual(dup_err["error"]["code"], "E_OUTPUT_EXISTS")


if __name__ == "__main__":
    unittest.main()
