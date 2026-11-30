"""Tests for uni-app UTS plugin scaffold generation and overwrite protection."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from aar2uts.classfile import ACC_ABSTRACT, ACC_INTERFACE, ACC_PUBLIC
from aar2uts.errors import Aar2UtsError, E_ARGUMENT, E_OUTPUT_EXISTS, E_OUTPUT_PARENT
from aar2uts.generator import generate_uts_plugin
from tests.fixtures_builder import build_aar_bytes, build_class_bytes, build_elf_bytes


def _sample_sdk_aar(elf_align: int = 16384) -> bytes:
    manifest = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.synthetic.barcode">
    <uses-sdk android:minSdkVersion="24" />
    <uses-permission android:name="android.permission.CAMERA" />
</manifest>
""".encode("utf-8")
    listener = build_class_bytes(
        "com/example/synthetic/barcode/BarcodeListener",
        access_flags=ACC_PUBLIC | ACC_INTERFACE | ACC_ABSTRACT,
        methods=[
            {
                "name": "onBarcode",
                "descriptor": "(Ljava/lang/String;)V",
                "flags": ACC_PUBLIC | ACC_ABSTRACT,
            }
        ],
    )
    multi_cb = build_class_bytes(
        "com/example/synthetic/barcode/DeviceObserver",
        access_flags=ACC_PUBLIC | ACC_INTERFACE | ACC_ABSTRACT,
        methods=[
            {
                "name": "onReady",
                "descriptor": "()V",
                "flags": ACC_PUBLIC | ACC_ABSTRACT,
            },
            {
                "name": "onError",
                "descriptor": "(ILjava/lang/String;)V",
                "flags": ACC_PUBLIC | ACC_ABSTRACT,
            },
        ],
    )
    scanner = build_class_bytes(
        "com/example/synthetic/barcode/BarcodeClient",
        methods=[
            {"name": "<init>", "descriptor": "()V", "flags": ACC_PUBLIC},
            {
                "name": "startScan",
                "descriptor": "(Lcom/example/synthetic/barcode/BarcodeListener;)Z",
                "flags": ACC_PUBLIC,
            },
            {
                "name": "stopScan",
                "descriptor": "()V",
                "flags": ACC_PUBLIC,
            },
        ],
    )
    return build_aar_bytes(
        manifest_bytes=manifest,
        classes={
            "com/example/synthetic/barcode/BarcodeListener.class": listener,
            "com/example/synthetic/barcode/DeviceObserver.class": multi_cb,
            "com/example/synthetic/barcode/BarcodeClient.class": scanner,
        },
        native_libs={
            "jni/arm64-v8a/libdemo.so": build_elf_bytes(
                elf_class=64, e_machine=183, pt_load_aligns=[elf_align]
            )
        },
    )


class GenerateUtsPluginTest(unittest.TestCase):
    def test_generates_complete_scaffold_with_keepalive_and_staleness_guard(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-gen-") as tmp:
            root = Path(tmp)
            aar_path = root / "vendor-barcode-release.aar"
            aar_bytes = _sample_sdk_aar(16384)
            aar_path.write_bytes(aar_bytes)

            out_dir = root / "vendor-barcode"
            result = generate_uts_plugin(aar_path, out_dir)
            self.assertEqual(result["status"], "generated")
            self.assertEqual(result["plugin_id"], "vendor-barcode")

            pkg = json.loads((out_dir / "package.json").read_text(encoding="utf-8"))
            self.assertEqual(pkg["id"], "vendor-barcode")
            self.assertEqual(pkg["dcloudext"]["type"], "uts")

            cfg = json.loads((out_dir / "utssdk/app-android/config.json").read_text(encoding="utf-8"))
            self.assertEqual(cfg["minSdkVersion"], 24)

            copied_lib = out_dir / "utssdk/app-android/libs/vendor-barcode-release.aar"
            self.assertEqual(copied_lib.read_bytes(), aar_bytes)

            iface_uts = (out_dir / "utssdk/interface.uts").read_text(encoding="utf-8")
            self.assertIn("export type BarcodeListenerCallback = (arg0: string) => void", iface_uts)
            self.assertIn("export type DeviceObserverCallbacks = {", iface_uts)
            self.assertIn("export type StartScan = (callback: BarcodeListenerCallback) => boolean", iface_uts)

            index_uts = (out_dir / "utssdk/app-android/index.uts").read_text(encoding="utf-8")
            self.assertIn("@UTSJS.keepAlive", index_uts)
            self.assertIn("let activeSubscriptionId: number = 0", index_uts)
            self.assertIn("const subscriptionId = ++activeSubscriptionId", index_uts)
            self.assertIn("if (subscriptionId !== activeSubscriptionId)", index_uts)
            self.assertIn("activeSubscriptionId += 1", index_uts)
            self.assertIn("registerDeviceObserver", index_uts)

            readme_gen = (out_dir / "README-generated.md").read_text(encoding="utf-8")
            self.assertIn("android.permission.CAMERA", readme_gen)
            self.assertIn("Unverified static scaffold", readme_gen)

    def test_refuses_existing_output_directory_and_missing_parent(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-overwrite-") as tmp:
            root = Path(tmp)
            aar_path = root / "demo.aar"
            aar_path.write_bytes(_sample_sdk_aar(16384))

            existing_empty = root / "existing-empty"
            existing_empty.mkdir()
            with self.assertRaises(Aar2UtsError) as cm_empty:
                generate_uts_plugin(aar_path, existing_empty)
            self.assertEqual(cm_empty.exception.code, E_OUTPUT_EXISTS)
            self.assertEqual(list(existing_empty.iterdir()), [])

            existing_file = root / "existing-file"
            existing_file.write_text("keep-me", encoding="utf-8")
            with self.assertRaises(Aar2UtsError) as cm_file:
                generate_uts_plugin(aar_path, existing_file)
            self.assertEqual(cm_file.exception.code, E_OUTPUT_EXISTS)
            self.assertEqual(existing_file.read_text(encoding="utf-8"), "keep-me")

            missing_parent = root / "no-such-parent" / "out"
            with self.assertRaises(Aar2UtsError) as cm_parent:
                generate_uts_plugin(aar_path, missing_parent)
            self.assertEqual(cm_parent.exception.code, E_OUTPUT_PARENT)

            with self.assertRaises(Aar2UtsError) as cm_id:
                generate_uts_plugin(aar_path, root / "new-out", plugin_id="../bad")
            self.assertEqual(cm_id.exception.code, E_ARGUMENT)

    def test_generate_notes_16k_warning_in_generated_readme(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-warn-") as tmp:
            root = Path(tmp)
            aar_path = root / "legacy4k.aar"
            aar_path.write_bytes(_sample_sdk_aar(4096))
            out_dir = root / "legacy-plugin"
            result = generate_uts_plugin(aar_path, out_dir, plugin_id="legacy-plugin")
            self.assertEqual(result["native_libs"]["status"], "fail")
            self.assertIn("16 KB Alignment Warning", (out_dir / "README-generated.md").read_text(encoding="utf-8"))
            self.assertIn("WARNING: 16 KB page alignment failure", (out_dir / "utssdk/app-android/index.uts").read_text(encoding="utf-8"))

    def test_generate_empty_jar_and_parameterized_ctor_class(self) -> None:
        from tests.fixtures_builder import build_jar_bytes

        with tempfile.TemporaryDirectory(prefix="aar2uts-edge-") as tmp:
            root = Path(tmp)
            empty_jar = root / "empty-assets.jar"
            empty_jar.write_bytes(build_jar_bytes({"META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\n"}))
            empty_out = root / "empty-out"
            generate_uts_plugin(empty_jar, empty_out)
            self.assertIn(
                "SdkBridgePlaceholder",
                (empty_out / "utssdk/interface.uts").read_text(encoding="utf-8"),
            )

            param_jar = root / "param-sdk.jar"
            param_jar.write_bytes(
                build_jar_bytes({
                    "com/example/ParamClient.class": build_class_bytes(
                        "com/example/ParamClient",
                        methods=[
                            {"name": "<init>", "descriptor": "(Landroid/content/Context;)V", "flags": ACC_PUBLIC},
                            {"name": "open", "descriptor": "(Ljava/lang/Object;)Z", "flags": ACC_PUBLIC},
                        ],
                    )
                })
            )
            param_out = root / "param-out"
            generate_uts_plugin(param_jar, param_out)
            index_uts = (param_out / "utssdk/app-android/index.uts").read_text(encoding="utf-8")
            self.assertIn("let paramClientInstance: ParamClient | null = null", index_uts)
            self.assertIn("TODO: Initialize ParamClient", index_uts)


if __name__ == "__main__":
    unittest.main()
