"""Comprehensive unit & CLI acceptance tests for python -m aar2uts upgrade."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

from aar2uts.classfile import (
    ACC_ABSTRACT,
    ACC_FINAL,
    ACC_INTERFACE,
    ACC_PROTECTED,
    ACC_PUBLIC,
    ACC_STATIC,
)
from aar2uts.generator import generate_uts_plugin
from aar2uts.upgrade import validate_chaos_scenario_v1
from tests.fixtures_builder import (
    build_aar_bytes,
    build_axml_bytes,
    build_class_bytes,
    build_elf_bytes,
    build_jar_bytes,
)

ROOT = Path(__file__).resolve().parents[1]


def _run_cli(*args: str, cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", "-m", "aar2uts", *args],
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    )


def _snapshot_tree_hashes(root: Path) -> dict[str, str]:
    return {
        str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def _manifest_xml(
    *,
    package: str = "com.vendor.synthetic",
    min_sdk: int | None = 23,
    target_sdk: int | None = 34,
    permissions: list[str] | None = None,
    components: list[tuple[str, str, bool | None]] | None = None,
) -> bytes:
    sdk_attrs = []
    if min_sdk is not None:
        sdk_attrs.append(f'android:minSdkVersion="{min_sdk}"')
    if target_sdk is not None:
        sdk_attrs.append(f'android:targetSdkVersion="{target_sdk}"')
    sdk_tag = f"<uses-sdk {' '.join(sdk_attrs)} />" if sdk_attrs else ""
    perm_tags = "".join(
        f'<uses-permission android:name="{perm}" />' for perm in (permissions or [])
    )
    comp_tags = "".join(
        f'<{tag} android:name="{name}"'
        + (f' android:exported="{"true" if exp else "false"}"' if exp is not None else "")
        + " />"
        for tag, name, exp in (components or [])
    )
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{package}">'
        f"{sdk_tag}{perm_tags}<application>{comp_tags}</application></manifest>"
    ).encode("utf-8")


class UpgradeAuditTest(unittest.TestCase):
    def test_compatible_minor_upgrade_and_artifacts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-up-ok-") as tmp:
            root = Path(tmp)
            old_aar = root / "sdk-1.0.aar"
            new_aar = root / "sdk-1.1.aar"
            out_dir = root / "upgrade-out"

            cb_old = build_class_bytes(
                "com/vendor/sdk/ScanListener",
                access_flags=ACC_PUBLIC | ACC_INTERFACE | ACC_ABSTRACT,
                methods=[
                    {"name": "onScan", "descriptor": "(Ljava/lang/String;)V", "flags": ACC_PUBLIC | ACC_ABSTRACT}
                ],
            )
            client_old = build_class_bytes(
                "com/vendor/sdk/ScannerClient",
                fields=[{"name": "VERSION", "descriptor": "I", "flags": ACC_PUBLIC | ACC_STATIC | ACC_FINAL}],
                methods=[
                    {"name": "<init>", "descriptor": "()V", "flags": ACC_PUBLIC},
                    {"name": "start", "descriptor": "(Lcom/vendor/sdk/ScanListener;)Z", "flags": ACC_PUBLIC},
                    {"name": "onConfig", "descriptor": "(I)V", "flags": ACC_PROTECTED},
                ],
            )
            client_new = build_class_bytes(
                "com/vendor/sdk/ScannerClient",
                fields=[
                    {"name": "VERSION", "descriptor": "I", "flags": ACC_PUBLIC | ACC_STATIC | ACC_FINAL},
                    {"name": "EXTRA_TAG", "descriptor": "Ljava/lang/String;", "flags": ACC_PUBLIC | ACC_STATIC | ACC_FINAL},
                ],
                methods=[
                    {"name": "<init>", "descriptor": "()V", "flags": ACC_PUBLIC},
                    {"name": "start", "descriptor": "(Lcom/vendor/sdk/ScanListener;)Z", "flags": ACC_PUBLIC},
                    {"name": "start", "descriptor": "(Lcom/vendor/sdk/ScanListener;I)Z", "flags": ACC_PUBLIC},
                    {"name": "stop", "descriptor": "()V", "flags": ACC_PUBLIC},
                    {"name": "onConfig", "descriptor": "(I)V", "flags": ACC_PROTECTED},
                ],
            )
            helper_new = build_class_bytes(
                "com/vendor/sdk/ExtraHelper",
                methods=[{"name": "ping", "descriptor": "()Ljava/lang/String;", "flags": ACC_PUBLIC | ACC_STATIC}],
            )
            elf_16k = build_elf_bytes(
                elf_class=64,
                e_machine=183,
                pt_load_aligns=[16384],
                symbols=[
                    ("JNI_OnLoad", 1, 2, 0, 1),
                    ("Java_com_vendor_sdk_ScannerClient_nativeInit", 1, 2, 0, 1),
                    ("internal_helper", 1, 2, 0, 1),
                ],
            )
            elf_16k_new = build_elf_bytes(
                elf_class=64,
                e_machine=183,
                pt_load_aligns=[16384],
                symbols=[
                    ("JNI_OnLoad", 1, 2, 0, 1),
                    ("Java_com_vendor_sdk_ScannerClient_nativeInit", 1, 2, 0, 1),
                    ("Java_com_vendor_sdk_ScannerClient_nativeStop", 1, 2, 0, 1),
                ],
            )
            manifest = _manifest_xml(permissions=["android.permission.CAMERA"])

            old_aar.write_bytes(
                build_aar_bytes(
                    manifest_bytes=manifest,
                    classes={
                        "com/vendor/sdk/ScanListener.class": cb_old,
                        "com/vendor/sdk/ScannerClient.class": client_old,
                    },
                    native_libs={"jni/arm64-v8a/libsdk.so": elf_16k},
                )
            )
            new_aar.write_bytes(
                build_aar_bytes(
                    manifest_bytes=manifest,
                    classes={
                        "com/vendor/sdk/ScanListener.class": cb_old,
                        "com/vendor/sdk/ScannerClient.class": client_new,
                        "com/vendor/sdk/ExtraHelper.class": helper_new,
                    },
                    native_libs={"jni/arm64-v8a/libsdk.so": elf_16k_new},
                )
            )

            proc = _run_cli("upgrade", str(old_aar), str(new_aar), "--out", str(out_dir))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stderr, "")

            report = json.loads(proc.stdout)
            self.assertEqual(report["status"], "compatible")
            self.assertEqual(report["exit_code"], 0)
            self.assertEqual(report["summary"]["breaking_count"], 0)
            self.assertEqual(report["summary"]["dimensions"]["page_size_16kb"], "compatible")
            self.assertEqual(report["summary"]["dimensions"]["native_jni"], "compatible")
            self.assertEqual(report["summary"]["dimensions"]["jvm_api"], "compatible")
            self.assertEqual(report["summary"]["dimensions"]["manifest"], "compatible")
            # Non-JNI symbol removal surfaces transparently as warning without false-failing
            self.assertTrue(any(w["code"] == "REMOVED_EXPORTED_SYMBOL" for w in report["warnings"]))

            expected_files = {
                "report.json",
                "report.md",
                "report.html",
                "uts-migration.patch",
                "uts-migration-notes.md",
                "chaos-regression.json",
            }
            self.assertEqual({p.name for p in out_dir.iterdir()}, expected_files)
            self.assertEqual(report, json.loads((out_dir / "report.json").read_text(encoding="utf-8")))

            html_text = (out_dir / "report.html").read_text(encoding="utf-8")
            self.assertNotIn("<script", html_text.lower())
            self.assertIn("Content-Security-Policy", html_text)

            # Ensure no absolute temp path leaks into generated bundle
            tmp_norm = str(root).replace("\\", "/")
            for fname in expected_files:
                content = (out_dir / fname).read_text(encoding="utf-8")
                self.assertNotIn(str(root), content)
                self.assertNotIn(tmp_norm, content)

            patch_text = (out_dir / "uts-migration.patch").read_text(encoding="utf-8")
            self.assertIn("--- a/utssdk/interface.uts", patch_text)
            self.assertIn("+++ b/utssdk/interface.uts", patch_text)
            self.assertIn("activeSubscriptionId", patch_text)

            chaos_obj = json.loads((out_dir / "chaos-regression.json").read_text(encoding="utf-8"))
            validate_chaos_scenario_v1(chaos_obj)
            self.assertEqual(chaos_obj["schema_version"], 1)
            self.assertEqual(chaos_obj["package_name"], "replace.with.app.package")
            self.assertEqual(chaos_obj["activity"], ".REPLACE_WITH_LAUNCHER_ACTIVITY")
            self.assertIn("<REPLACE_WITH_APP_PACKAGE>", chaos_obj["description"])
            self.assertIn("<REPLACE_WITH_LAUNCHER_ACTIVITY>", chaos_obj["description"])
            actions = [step["action"] for step in chaos_obj["steps"]]
            self.assertEqual(
                actions,
                [
                    "launch_activity",
                    "airgap_enable",
                    "assert_airgap",
                    "trim_memory",
                    "process_kill",
                    "launch_activity",
                    "logcat_wait",
                ],
            )
            self.assertIn("<REPLACE_WITH_APP_PACKAGE>", chaos_obj["steps"][-1]["pattern"])
            self.assertIn("<REPLACE_WITH_LAUNCHER_ACTIVITY>", chaos_obj["steps"][-1]["pattern"])

    def test_zero_elf64_reports_no_64bit_native_libs_honestly(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-up-no64-") as tmp:
            root = Path(tmp)
            old_aar = root / "java-old.aar"
            new_aar = root / "java-new.aar"
            out_dir = root / "out"

            manifest = _manifest_xml()
            cls_v1 = build_class_bytes(
                "com/vendor/pure/Api",
                methods=[{"name": "version", "descriptor": "()I", "flags": ACC_PUBLIC | ACC_STATIC}],
            )
            elf32 = build_elf_bytes(elf_class=32, e_machine=40, pt_load_aligns=[4096])

            old_aar.write_bytes(
                build_aar_bytes(
                    manifest_bytes=manifest,
                    classes={"com/vendor/pure/Api.class": cls_v1},
                    native_libs={"jni/armeabi-v7a/libpure.so": elf32},
                )
            )
            new_aar.write_bytes(
                build_aar_bytes(
                    manifest_bytes=manifest,
                    classes={"com/vendor/pure/Api.class": cls_v1},
                    native_libs={"jni/armeabi-v7a/libpure.so": elf32},
                )
            )

            proc = _run_cli("upgrade", str(old_aar), str(new_aar), "--out", str(out_dir))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            report = json.loads(proc.stdout)
            page = report["dimensions"]["page_size_16kb"]
            self.assertEqual(page["status"], "no_64bit_native_libs")
            self.assertEqual(page["elf64_count"], {"old": 0, "new": 0})
            self.assertIn("No 64-bit native libraries found", page["note"])

    def test_breaking_jvm_changes_and_plugin_dir_readonly_patch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-up-jvm-") as tmp:
            root = Path(tmp)
            old_aar = root / "vendor-v1.aar"
            new_aar = root / "vendor-v2.aar"
            plugin_dir = root / "existing-uts-plugin"
            out_dir = root / "upgrade-report"

            cb_v1 = build_class_bytes(
                "com/vendor/cb/StatusListener",
                access_flags=ACC_PUBLIC | ACC_INTERFACE | ACC_ABSTRACT,
                methods=[
                    {"name": "onStatus", "descriptor": "(Ljava/lang/String;)V", "flags": ACC_PUBLIC | ACC_ABSTRACT}
                ],
            )
            cb_v2 = build_class_bytes(
                "com/vendor/cb/StatusListener",
                access_flags=ACC_PUBLIC | ACC_INTERFACE | ACC_ABSTRACT,
                methods=[
                    {"name": "onStatus", "descriptor": "(Ljava/lang/String;I)V", "flags": ACC_PUBLIC | ACC_ABSTRACT},
                    {"name": "onClosed", "descriptor": "()V", "flags": ACC_PUBLIC | ACC_ABSTRACT},
                ],
            )
            client_v1 = build_class_bytes(
                "com/vendor/cb/Client",
                fields=[
                    {"name": "timeoutMs", "descriptor": "I", "flags": ACC_PUBLIC},
                    {"name": "secretFlag", "descriptor": "Z", "flags": ACC_PROTECTED},
                ],
                methods=[
                    {"name": "<init>", "descriptor": "()V", "flags": ACC_PUBLIC},
                    {"name": "connect", "descriptor": "(Ljava/lang/String;Lcom/vendor/cb/StatusListener;)Z", "flags": ACC_PUBLIC},
                    {"name": "legacyPing", "descriptor": "()V", "flags": ACC_PUBLIC},
                    {"name": "onHook", "descriptor": "(I)V", "flags": ACC_PROTECTED},
                ],
            )
            client_v2 = build_class_bytes(
                "com/vendor/cb/Client",
                fields=[
                    {"name": "timeoutMs", "descriptor": "J", "flags": ACC_PUBLIC},
                ],
                methods=[
                    {"name": "<init>", "descriptor": "()V", "flags": ACC_PUBLIC},
                    {"name": "connect", "descriptor": "(Ljava/lang/String;ILcom/vendor/cb/StatusListener;)Z", "flags": ACC_PUBLIC},
                    {"name": "reconnect", "descriptor": "()Z", "flags": ACC_PUBLIC},
                ],
            )
            removed_v1 = build_class_bytes(
                "com/vendor/cb/DeprecatedApi",
                methods=[{"name": "run", "descriptor": "()V", "flags": ACC_PUBLIC}],
            )

            old_aar.write_bytes(
                build_aar_bytes(
                    manifest_bytes=_manifest_xml(package="com.vendor.cb", min_sdk=21),
                    classes={
                        "com/vendor/cb/StatusListener.class": cb_v1,
                        "com/vendor/cb/Client.class": client_v1,
                        "com/vendor/cb/DeprecatedApi.class": removed_v1,
                    },
                )
            )
            new_aar.write_bytes(
                build_aar_bytes(
                    manifest_bytes=_manifest_xml(package="com.vendor.cb", min_sdk=26),
                    classes={
                        "com/vendor/cb/StatusListener.class": cb_v2,
                        "com/vendor/cb/Client.class": client_v2,
                    },
                )
            )

            # Generate baseline plugin from v1 and add a custom user helper type
            generate_uts_plugin(old_aar, plugin_dir, plugin_id="vendor-cb")
            iface_path = plugin_dir / "utssdk" / "interface.uts"
            iface_path.write_text(
                iface_path.read_text(encoding="utf-8")
                + "\nexport type UserCustomOptions = { retries: number }\n",
                encoding="utf-8",
                newline="\n",
            )
            plugin_before = _snapshot_tree_hashes(plugin_dir)

            proc = _run_cli(
                "upgrade",
                str(old_aar),
                str(new_aar),
                "--out",
                str(out_dir),
                "--plugin-dir",
                str(plugin_dir),
            )
            self.assertEqual(proc.returncode, 1, proc.stderr)

            # CRITICAL: existing plugin directory must remain 100% untouched
            self.assertEqual(plugin_before, _snapshot_tree_hashes(plugin_dir))

            report = json.loads(proc.stdout)
            self.assertEqual(report["status"], "breaking")
            self.assertTrue(report["inputs"]["plugin_dir"]["provided"])
            codes = {b["code"] for b in report["breaking_changes"]}
            self.assertTrue(
                {
                    "REMOVED_PUBLIC_CLASS",
                    "REMOVED_PUBLIC_METHOD",
                    "METHOD_SIGNATURE_CHANGED",
                    "INTERFACE_ABSTRACT_METHOD_ADDED",
                    "REMOVED_PUBLIC_FIELD",
                    "FIELD_TYPE_CHANGED",
                    "MIN_SDK_INCREASED",
                }.issubset(codes),
                codes,
            )

            patch_text = (out_dir / "uts-migration.patch").read_text(encoding="utf-8")
            self.assertIn("--- a/utssdk/interface.uts", patch_text)
            self.assertIn("--- a/utssdk/app-android/index.uts", patch_text)
            self.assertIn("--- a/utssdk/app-android/config.json", patch_text)
            self.assertIn("+export type StatusListenerCallbacks =", patch_text)
            self.assertIn("UserCustomOptions", (out_dir / "uts-migration-notes.md").read_text(encoding="utf-8") + patch_text)
            # Ensure custom user type was NOT removed in patch
            self.assertNotIn("-export type UserCustomOptions", patch_text)
            # Ensure @UTSJS.keepAlive and activeSubscriptionId guard are preserved in patched index.uts
            self.assertIn("@UTSJS.keepAlive", patch_text)
            self.assertIn("activeSubscriptionId", patch_text)
            self.assertIn('"minSdkVersion": 26', patch_text)

    def test_missing_jni_symbol_and_16kb_regressions(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-up-elf-") as tmp:
            root = Path(tmp)
            manifest = _manifest_xml()

            # 1) Removed JNI symbol + 16 KB regression (16384 -> 4096)
            old_aar = root / "native-v1.aar"
            new_reg = root / "native-v2-reg.aar"
            old_aar.write_bytes(
                build_aar_bytes(
                    manifest_bytes=manifest,
                    classes={},
                    native_libs={
                        "jni/arm64-v8a/libnative.so": build_elf_bytes(
                            elf_class=64,
                            e_machine=183,
                            pt_load_aligns=[16384],
                            symbols=[
                                ("JNI_OnLoad", 1, 2, 0, 1),
                                ("Java_com_vendor_Native_ping", 1, 2, 0, 1),
                            ],
                        )
                    },
                )
            )
            new_reg.write_bytes(
                build_aar_bytes(
                    manifest_bytes=manifest,
                    classes={},
                    native_libs={
                        "jni/arm64-v8a/libnative.so": build_elf_bytes(
                            elf_class=64,
                            e_machine=183,
                            pt_load_aligns=[4096],
                            symbols=[("JNI_OnLoad", 1, 2, 0, 1)],
                        )
                    },
                )
            )
            out1 = root / "out-reg"
            p1 = _run_cli("upgrade", str(old_aar), str(new_reg), "--out", str(out1))
            self.assertEqual(p1.returncode, 1, p1.stderr)
            r1 = json.loads(p1.stdout)
            codes1 = {b["code"] for b in r1["breaking_changes"]}
            self.assertIn("REMOVED_JNI_SYMBOL", codes1)
            self.assertIn("PAGE_SIZE_16KB_REGRESSION", codes1)

            # 2) Newly introduced unaligned 64-bit .so + non-congruent ELF64
            old_32 = root / "old-32.aar"
            new_bad_64 = root / "new-bad-64.aar"
            old_32.write_bytes(
                build_aar_bytes(
                    manifest_bytes=manifest,
                    classes={},
                    native_libs={"jni/armeabi-v7a/libnative.so": build_elf_bytes(elf_class=32, e_machine=40, pt_load_aligns=[4096])},
                )
            )
            new_bad_64.write_bytes(
                build_aar_bytes(
                    manifest_bytes=manifest,
                    classes={},
                    native_libs={
                        "jni/armeabi-v7a/libnative.so": build_elf_bytes(elf_class=32, e_machine=40, pt_load_aligns=[4096]),
                        "jni/arm64-v8a/libnew.so": build_elf_bytes(elf_class=64, e_machine=183, pt_load_aligns=[4096]),
                        "jni/x86_64/libincongruent.so": build_elf_bytes(
                            elf_class=64, e_machine=62, pt_load_aligns=[16384], p_offset=128, p_vaddr=0
                        ),
                    },
                )
            )
            out2 = root / "out-new-unaligned"
            p2 = _run_cli("upgrade", str(old_32), str(new_bad_64), "--out", str(out2))
            self.assertEqual(p2.returncode, 1, p2.stderr)
            r2 = json.loads(p2.stdout)
            new_unaligned = {item["subject"] for item in r2["breaking_changes"] if item["code"] == "NEW_UNALIGNED_64BIT_SO"}
            self.assertEqual(new_unaligned, {"arm64-v8a/libnew.so", "x86_64/libincongruent.so"})

            # 3) Pre-existing 4K -> 4K surfaces as warning without failing regression
            old_4k = root / "old-4k.aar"
            new_4k = root / "new-4k.aar"
            elf_4k = build_elf_bytes(elf_class=64, e_machine=183, pt_load_aligns=[4096])
            old_4k.write_bytes(build_aar_bytes(manifest_bytes=manifest, classes={}, native_libs={"jni/arm64-v8a/liba.so": elf_4k}))
            new_4k.write_bytes(build_aar_bytes(manifest_bytes=manifest, classes={}, native_libs={"jni/arm64-v8a/liba.so": elf_4k}))
            out3 = root / "out-pre4k"
            p3 = _run_cli("upgrade", str(old_4k), str(new_4k), "--out", str(out3))
            self.assertEqual(p3.returncode, 0, p3.stderr)
            r3 = json.loads(p3.stdout)
            self.assertTrue(any(w["code"] == "PREEXISTING_UNALIGNED_64BIT_SO" for w in r3["warnings"]))

    def test_manifest_permission_and_exported_component_deltas_and_axml(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-up-man-") as tmp:
            root = Path(tmp)
            old_aar = root / "man-v1.aar"
            new_aar = root / "man-v2.aar"
            new_perm_only = root / "man-perm.aar"

            old_aar.write_bytes(
                build_aar_bytes(
                    manifest_bytes=_manifest_xml(
                        min_sdk=23,
                        target_sdk=33,
                        permissions=["android.permission.INTERNET"],
                        components=[("service", ".SyncService", False)],
                    ),
                    classes={},
                )
            )
            new_aar.write_bytes(
                build_aar_bytes(
                    manifest_bytes=_manifest_xml(
                        min_sdk=23,
                        target_sdk=35,
                        permissions=["android.permission.INTERNET", "android.permission.CAMERA"],
                        components=[
                            ("service", ".SyncService", True),
                            ("activity", ".HiddenDebugActivity", True),
                        ],
                    ),
                    classes={},
                )
            )
            new_perm_only.write_bytes(
                build_aar_bytes(
                    manifest_bytes=_manifest_xml(
                        min_sdk=23,
                        target_sdk=35,
                        permissions=["android.permission.INTERNET", "android.permission.BLUETOOTH_SCAN"],
                        components=[("service", ".SyncService", False)],
                    ),
                    classes={},
                )
            )

            # Without --allow-permission-additions -> exit 1
            p_perm_fail = _run_cli("upgrade", str(old_aar), str(new_perm_only), "--out", str(root / "out-perm-fail"))
            self.assertEqual(p_perm_fail.returncode, 1, p_perm_fail.stderr)
            r_perm_fail = json.loads(p_perm_fail.stdout)
            self.assertEqual({b["code"] for b in r_perm_fail["breaking_changes"]}, {"ADDED_PERMISSION"})

            # With --allow-permission-additions -> exit 0 with warning + TARGET_SDK_SHIFTED
            p_perm_ok = _run_cli(
                "upgrade",
                str(old_aar),
                str(new_perm_only),
                "--out",
                str(root / "out-perm-ok"),
                "--allow-permission-additions",
            )
            self.assertEqual(p_perm_ok.returncode, 0, p_perm_ok.stderr)
            r_perm_ok = json.loads(p_perm_ok.stdout)
            warn_codes = {w["code"] for w in r_perm_ok["warnings"]}
            self.assertEqual(warn_codes, {"ADDED_PERMISSION_ALLOWED", "TARGET_SDK_SHIFTED"})

            # Newly exported="true" components (including false->true flip!) -> exit 1
            p_comp = _run_cli(
                "upgrade",
                str(old_aar),
                str(new_aar),
                "--out",
                str(root / "out-comp"),
                "--allow-permission-additions",
            )
            self.assertEqual(p_comp.returncode, 1, p_comp.stderr)
            r_comp = json.loads(p_comp.stdout)
            exp_subjects = {b["subject"] for b in r_comp["breaking_changes"] if b["code"] == "ADDED_EXPORTED_COMPONENT"}
            self.assertEqual(
                exp_subjects,
                {
                    "service:com.vendor.synthetic.SyncService",
                    "activity:com.vendor.synthetic.HiddenDebugActivity",
                },
            )

            # Binary AXML comparison also flags added permission & newly exported receiver
            axml_old = root / "axml-old.aar"
            axml_new = root / "axml-new.aar"
            axml_old.write_bytes(
                build_aar_bytes(
                    manifest_bytes=build_axml_bytes(
                        package="com.vendor.axml",
                        min_sdk=24,
                        permissions=["android.permission.INTERNET"],
                        services=[".BgService"],
                        receivers=[],
                    ),
                    classes={},
                )
            )
            axml_new.write_bytes(
                build_aar_bytes(
                    manifest_bytes=build_axml_bytes(
                        package="com.vendor.axml",
                        min_sdk=24,
                        permissions=["android.permission.INTERNET", "android.permission.RECORD_AUDIO"],
                        services=[".BgService"],
                        receivers=[".ExportedAlarmReceiver"],
                    ),
                    classes={},
                )
            )
            p_axml = _run_cli("upgrade", str(axml_old), str(axml_new), "--out", str(root / "out-axml"))
            self.assertEqual(p_axml.returncode, 1, p_axml.stderr)
            r_axml = json.loads(p_axml.stdout)
            self.assertEqual(
                {b["code"] for b in r_axml["breaking_changes"]},
                {"ADDED_PERMISSION", "ADDED_EXPORTED_COMPONENT"},
            )

    def test_overwrite_refusal_and_invalid_inputs_exit_2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-up-err-") as tmp:
            root = Path(tmp)
            ok_aar = root / "ok.aar"
            ok_aar.write_bytes(build_aar_bytes(manifest_bytes=_manifest_xml(), classes={}))
            corrupt = root / "corrupt.aar"
            corrupt.write_bytes(b"not-a-zip")

            existing_empty = root / "existing-empty"
            existing_empty.mkdir()
            p_exists = _run_cli("upgrade", str(ok_aar), str(ok_aar), "--out", str(existing_empty))
            self.assertEqual(p_exists.returncode, 2)
            self.assertEqual(p_exists.stdout, "")
            self.assertEqual(json.loads(p_exists.stderr)["error"]["code"], "E_OUTPUT_EXISTS")
            self.assertEqual(list(existing_empty.iterdir()), [])

            missing_parent = root / "missing-parent" / "out"
            p_parent = _run_cli("upgrade", str(ok_aar), str(ok_aar), "--out", str(missing_parent))
            self.assertEqual(p_parent.returncode, 2)
            self.assertEqual(json.loads(p_parent.stderr)["error"]["code"], "E_OUTPUT_PARENT")

            out_not_created = root / "should-not-exist"
            p_corrupt = _run_cli("upgrade", str(ok_aar), str(corrupt), "--out", str(out_not_created))
            self.assertEqual(p_corrupt.returncode, 2)
            self.assertEqual(json.loads(p_corrupt.stderr)["error"]["code"], "E_ARCHIVE")
            self.assertFalse(out_not_created.exists())

            bad_plugin = root / "empty-plugin"
            bad_plugin.mkdir()
            p_plug = _run_cli(
                "upgrade",
                str(ok_aar),
                str(ok_aar),
                "--out",
                str(out_not_created),
                "--plugin-dir",
                str(bad_plugin),
            )
            self.assertEqual(p_plug.returncode, 2)
            self.assertEqual(json.loads(p_plug.stderr)["error"]["code"], "E_NOT_FOUND")
            self.assertFalse(out_not_created.exists())

    def test_html_xss_escaping_and_jar_support(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-up-xss-") as tmp:
            root = Path(tmp)
            old_jar = root / "old.jar"
            new_jar = root / "new.jar"
            old_jar.write_bytes(
                build_jar_bytes({
                    "com/xss/<script>alert(1)<script>.class": build_class_bytes(
                        "com/xss/<script>alert(1)<script>",
                        methods=[{"name": "run", "descriptor": "()V", "flags": ACC_PUBLIC}],
                    )
                })
            )
            new_jar.write_bytes(build_jar_bytes({"META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\n"}))
            out_dir = root / "xss-out"
            proc = _run_cli("upgrade", str(old_jar), str(new_jar), "--out", str(out_dir))
            self.assertEqual(proc.returncode, 1, proc.stderr)
            html_text = (out_dir / "report.html").read_text(encoding="utf-8")
            self.assertNotIn("<script>alert(1)<script>", html_text)
            self.assertIn("&lt;script&gt;alert(1)&lt;script&gt;", html_text)
            self.assertIsNone(re.search(r"<script\b", html_text, re.IGNORECASE))

            old_aar = root / "old-xss.aar"
            new_aar = root / "new-xss.aar"
            old_aar.write_bytes(build_aar_bytes(manifest_bytes=_manifest_xml(), classes={}))
            new_aar.write_bytes(
                build_aar_bytes(
                    manifest_bytes=_manifest_xml(
                        components=[("service", ".Xss&lt;script&gt;alert(1)&lt;/script&gt;Service", True)]
                    ),
                    classes={},
                )
            )
            out_aar_dir = root / "xss-aar-out"
            proc_aar = _run_cli("upgrade", str(old_aar), str(new_aar), "--out", str(out_aar_dir))
            self.assertEqual(proc_aar.returncode, 1, proc_aar.stderr)
            aar_html = (out_aar_dir / "report.html").read_text(encoding="utf-8")
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", aar_html)
            self.assertIsNone(re.search(r"<script\b", aar_html, re.IGNORECASE))

    def test_abi_mismatch_invalid_elf_and_class_member_modifier_breaks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-up-mod-") as tmp:
            root = Path(tmp)
            manifest = _manifest_xml()
            base_cls = build_class_bytes(
                "com/vendor/mod/ServiceApi",
                interfaces=["com/vendor/mod/Marker"],
                fields=[{"name": "retries", "descriptor": "I", "flags": ACC_PUBLIC}],
                methods=[
                    {"name": "<init>", "descriptor": "()V", "flags": ACC_PUBLIC},
                    {"name": "open", "descriptor": "()V", "flags": ACC_PUBLIC},
                    {"name": "hook", "descriptor": "()V", "flags": ACC_PROTECTED},
                ],
            )
            new_cls = build_class_bytes(
                "com/vendor/mod/ServiceApi",
                access_flags=ACC_PUBLIC | ACC_FINAL | 0x0020,
                super_internal_name="com/vendor/mod/NewBase",
                interfaces=[],
                fields=[{"name": "retries", "descriptor": "I", "flags": ACC_PUBLIC | ACC_FINAL}],
                methods=[
                    {"name": "<init>", "descriptor": "()V", "flags": ACC_PUBLIC},
                    {"name": "open", "descriptor": "()V", "flags": ACC_PROTECTED},
                    {"name": "hook", "descriptor": "()V", "flags": ACC_PROTECTED | ACC_STATIC},
                ],
            )

            old_aar = root / "mod-v1.aar"
            new_aar = root / "mod-v2.aar"
            old_aar.write_bytes(
                build_aar_bytes(
                    manifest_bytes=manifest,
                    classes={"com/vendor/mod/ServiceApi.class": base_cls},
                    native_libs={
                        "jni/arm64-v8a/libm.so": build_elf_bytes(elf_class=64, e_machine=183, pt_load_aligns=[16384]),
                        "jni/armeabi-v7a/libm.so": build_elf_bytes(elf_class=32, e_machine=40, pt_load_aligns=[4096]),
                    },
                )
            )
            new_aar.write_bytes(
                build_aar_bytes(
                    manifest_bytes=manifest,
                    classes={"com/vendor/mod/ServiceApi.class": new_cls},
                    native_libs={
                        # e_machine=62 (x86_64) placed inside arm64-v8a -> ABI_MISMATCH
                        "jni/arm64-v8a/libm.so": build_elf_bytes(elf_class=64, e_machine=62, pt_load_aligns=[16384]),
                        "jni/x86_64/libcorrupt.so": b"not-an-elf",
                    },
                )
            )
            out_dir = root / "mod-out"
            proc = _run_cli("upgrade", str(old_aar), str(new_aar), "--out", str(out_dir))
            self.assertEqual(proc.returncode, 1, proc.stderr)
            report = json.loads(proc.stdout)
            codes = {b["code"] for b in report["breaking_changes"]}
            self.assertTrue(
                {
                    "CLASS_MADE_FINAL",
                    "SUPERCLASS_CHANGED",
                    "REMOVED_INTERFACE",
                    "METHOD_VISIBILITY_NARROWED",
                    "METHOD_STATIC_CHANGED",
                    "FIELD_MADE_FINAL",
                    "REMOVED_ABI",
                    "ABI_MISMATCH",
                    "INVALID_ELF",
                }.issubset(codes),
                codes,
            )


if __name__ == "__main__":
    unittest.main()
