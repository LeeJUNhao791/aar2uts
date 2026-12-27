"""Comprehensive tests for aar2uts harmony-audit (HM1xx-HM3xx, redaction, CSP HTML, CLI 0/1/2)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from aar2uts import __version__, audit_harmony_parity, run_harmony_audit_to_dir
from aar2uts.classfile import ACC_ABSTRACT, ACC_INTERFACE, ACC_PUBLIC
from aar2uts.elf_check import STB_GLOBAL, STT_FUNC, STV_DEFAULT
from aar2uts.harmony_audit import parse_jni_symbol_to_napi, redact_text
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


def _manifest_bytes(pkg: str = "com.example.harmony") -> bytes:
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{pkg}">'
        '<uses-sdk android:minSdkVersion="24" />'
        "</manifest>"
    ).encode("utf-8")


def _build_jni_aar(*, symbols: list[str] | None = None, align: int = 16384) -> bytes:
    listener = build_class_bytes(
        "com/example/harmony/ScanListener",
        access_flags=ACC_PUBLIC | ACC_INTERFACE | ACC_ABSTRACT,
        methods=[{"name": "onResult", "descriptor": "(Ljava/lang/String;)V", "flags": ACC_PUBLIC | ACC_ABSTRACT}],
    )
    client = build_class_bytes(
        "com/example/harmony/NativeScanner",
        methods=[
            {"name": "<init>", "descriptor": "()V", "flags": ACC_PUBLIC},
            {"name": "startScan", "descriptor": "(Lcom/example/harmony/ScanListener;)Z", "flags": ACC_PUBLIC},
        ],
    )
    libs: dict[str, bytes] = {}
    if symbols is not None:
        elf_syms = [(sym, STB_GLOBAL, STT_FUNC, STV_DEFAULT, 1) for sym in symbols]
        libs["jni/arm64-v8a/libscanner.so"] = build_elf_bytes(
            elf_class=64,
            e_machine=183,
            pt_load_aligns=[align],
            symbols=elf_syms,
        )
    return build_aar_bytes(
        manifest_bytes=_manifest_bytes(),
        classes={
            "com/example/harmony/ScanListener.class": listener,
            "com/example/harmony/NativeScanner.class": client,
        },
        native_libs=libs,
    )


class HarmonyAuditTest(unittest.TestCase):
    def test_version_is_0_5_0(self) -> None:
        self.assertEqual(__version__, "0.5.0")
        proc = _run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("0.5.0", proc.stdout)
        self.assertNotIn("preview", proc.stdout)

    def test_pure_java_aar_is_honestly_clean_without_false_alarms(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-hm-java-") as tmp:
            root = Path(tmp)
            aar_path = root / "pure-java.aar"
            aar_path.write_bytes(_build_jni_aar(symbols=None))
            out_dir = root / "out-java"

            proc = _run_cli("harmony-audit", str(aar_path), "--out", str(out_dir), "--format", "json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stderr, "")
            report = json.loads(proc.stdout)
            self.assertEqual(report["status"], "pass")
            self.assertEqual(report["exit_code"], 0)
            self.assertEqual(report["summary"]["elf64_count"], 0)
            self.assertEqual(report["summary"]["total_so_count"], 0)
            self.assertEqual(report["summary"]["native_status"], "no_native_jni_surface")
            self.assertEqual(report["summary"]["total_findings"], 0)
            self.assertFalse(report["scaffold"]["napi_stub_emitted"])
            self.assertTrue((out_dir / "report.json").is_file())
            self.assertTrue((out_dir / "report.md").is_file())
            self.assertTrue((out_dir / "report.html").is_file())
            self.assertTrue((out_dir / "harmony-scaffold/utssdk/app-harmony/index.uts").is_file())
            self.assertFalse((out_dir / "harmony-scaffold/utssdk/app-harmony/napi_bridge_stub.cpp").exists())
            self.assertTrue((out_dir / "harmony-scaffold/README-harmony-migration.md").is_file())

    def test_hm101_hm102_hm103_uts_arkts_audit_and_readonly_guarantee(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-hm-uts-") as tmp:
            root = Path(tmp)
            aar_path = root / "sdk.aar"
            aar_path.write_bytes(_build_jni_aar(symbols=None))

            plugin = root / "legacy-uts-plugin"
            android_dir = plugin / "utssdk/app-android"
            android_dir.mkdir(parents=True)
            (plugin / "utssdk/interface.uts").write_text(
                "export function initBridge(opts: { key: string }): { ok: boolean } {\n"
                "  return { ok: true }\n"
                "}\n",
                encoding="utf-8",
            )
            (android_dir / "index.uts").write_text(
                "import Activity from 'android.app.Activity'\n"
                "export const defaults = { retries: 3 }\n"
                "export function runLegacy(raw, payload: any) {\n"
                "  const act: Activity | null = UTSAndroid.getUniActivity()\n"
                "  const merged = Object.assign({}, payload as unknown)\n"
                "  merged['dynamicProp'] = eval('1 + 1')\n"
                "  const fn = new Function('return 42')\n"
                "  return { act, merged, fn }\n"
                "}\n"
                "@UTSJS.keepAlive\n"
                "export function registerScan(callback: (msg: string) => void): void {\n"
                "  callback({ code: 0, msg: 'ok' })\n"
                "}\n",
                encoding="utf-8",
            )

            before = {
                p.relative_to(plugin).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                for p in plugin.rglob("*")
                if p.is_file()
            }

            report = audit_harmony_parity(aar_path, plugin_dir=plugin, fail_on="high")
            self.assertEqual(report["status"], "fail")
            self.assertEqual(report["exit_code"], 1)
            rule_ids = {f["rule_id"] for f in report["findings"]}
            self.assertIn("HM101", rule_ids)
            self.assertIn("HM102", rule_ids)
            self.assertIn("HM103", rule_ids)
            self.assertGreater(report["summary"]["by_rule"]["HM101"], 0)
            self.assertGreater(report["summary"]["by_rule"]["HM102"], 0)
            self.assertGreater(report["summary"]["by_rule"]["HM103"], 0)

            after = {
                p.relative_to(plugin).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                for p in plugin.rglob("*")
                if p.is_file()
            }
            self.assertEqual(before, after)

    def test_clean_arkts_uts_plugin_has_zero_false_positives(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-hm-clean-uts-") as tmp:
            root = Path(tmp)
            aar_path = root / "clean.aar"
            aar_path.write_bytes(_build_jni_aar(symbols=None))

            plugin = root / "hardened-uts-plugin"
            (plugin / "utssdk/app-android").mkdir(parents=True)
            (plugin / "utssdk/app-harmony").mkdir(parents=True)
            (plugin / "utssdk/interface.uts").write_text(
                "// Comments mentioning any, unknown, eval(), UTSAndroid must be ignored.\n"
                "export interface ScanConfig {\n"
                "  timeoutMs: number\n"
                "  label: string\n"
                "}\n"
                "export interface ScanResult {\n"
                "  ok: boolean\n"
                "  payload: string\n"
                "}\n",
                encoding="utf-8",
            )
            (plugin / "utssdk/app-android/index.uts").write_text(
                "import { ScanConfig, ScanResult } from '../interface.uts'\n"
                "let activeSubscriptionId: number = 0\n"
                "export function startAndroid(cfg: ScanConfig): ScanResult {\n"
                "  const act = UTSAndroid.getUniActivity()\n"
                "  const note: string = 'any eval(1) inside string literal is fine'\n"
                "  const items: Array<number> = [1, 2]\n"
                "  for (let i: number = 0; i < items.length; i++) {\n"
                "    items[i] = i + 1\n"
                "  }\n"
                "  const out: ScanResult = { ok: act !== null, payload: cfg.label + note }\n"
                "  return out\n"
                "}\n"
                "export function dispose(): void {\n"
                "  activeSubscriptionId++\n"
                "}\n",
                encoding="utf-8",
            )
            (plugin / "utssdk/app-harmony/index.uts").write_text(
                "import common from '@kit.AbilityKit'\n"
                "import { ScanConfig, ScanResult } from '../interface.uts'\n"
                "let harmonyContext: common.UIAbilityContext | null = null\n"
                "let activeSubscriptionId: number = 0\n"
                "export function initHarmony(ctx: common.UIAbilityContext): void {\n"
                "  harmonyContext = ctx\n"
                "}\n"
                "// @Sendable callback parity via activeSubscriptionId guard\n"
                "export function registerListener(cb: (res: ScanResult) => void): ScanResult {\n"
                "  const subscriptionId: number = ++activeSubscriptionId\n"
                "  const res: ScanResult = { ok: harmonyContext !== null, payload: 'ready' }\n"
                "  if (subscriptionId === activeSubscriptionId) {\n"
                "    cb(res)\n"
                "  }\n"
                "  return res\n"
                "}\n"
                "export function dispose(): void {\n"
                "  activeSubscriptionId++\n"
                "  harmonyContext = null\n"
                "}\n",
                encoding="utf-8",
            )

            report = audit_harmony_parity(aar_path, plugin_dir=plugin, fail_on="low")
            self.assertEqual(report["status"], "pass", report["findings"])
            self.assertEqual(report["exit_code"], 0)
            self.assertEqual(report["findings"], [])
            self.assertTrue(report["uts_audit"]["has_app_harmony"])
            self.assertTrue(report["uts_audit"]["has_uiability_context"])

    def test_hm201_hm202_hm203_jni_elf_and_cpp_and_fail_on_thresholds(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-hm-jni-") as tmp:
            root = Path(tmp)
            aar_path = root / "native-jni.aar"
            aar_path.write_bytes(
                _build_jni_aar(
                    symbols=[
                        "JNI_OnLoad",
                        "Java_com_example_harmony_NativeScanner_start_1scan",
                        "Java_com_example_harmony_NativeScanner_stopScan",
                    ]
                )
            )
            cpp_dir = root / "native-cpp"
            cpp_dir.mkdir()
            (cpp_dir / "scanner_jni.cpp").write_text(
                "#include <jni.h>\n"
                "static JavaVM* g_vm = nullptr;\n"
                "static jobject g_cb = nullptr;\n"
                "JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {\n"
                "  g_vm = vm;\n"
                "  return JNI_VERSION_1_6;\n"
                "}\n"
                "JNIEXPORT void JNICALL Java_com_example_harmony_NativeScanner_start_1scan(JNIEnv* env, jobject thiz, jobject cb) {\n"
                "  g_cb = env->NewGlobalRef(cb);\n"
                "  JNIEnv* workerEnv = nullptr;\n"
                "  g_vm->AttachCurrentThread(&workerEnv, nullptr);\n"
                "  jclass cls = workerEnv->FindClass(\"com/example/harmony/ScanListener\");\n"
                "  jmethodID mid = workerEnv->GetMethodID(cls, \"onResult\", \"(Ljava/lang/String;)V\");\n"
                "  workerEnv->CallVoidMethod(g_cb, mid, nullptr);\n"
                "  g_vm->DetachCurrentThread();\n"
                "}\n",
                encoding="utf-8",
            )

            out_dir = root / "harmony-out"
            report = run_harmony_audit_to_dir(
                aar_path,
                native_src=cpp_dir,
                output_dir=out_dir,
                fail_on="high",
            )
            self.assertEqual(report["status"], "fail")
            self.assertEqual(report["exit_code"], 1)
            rule_ids = {f["rule_id"] for f in report["findings"]}
            self.assertEqual(rule_ids, {"HM201", "HM202", "HM203"})

            # Check deterministic 1-to-1 JNI -> NAPI mapping
            mappings = report["native_audit"]["jni_to_napi_mapping"]
            mapped_syms = {m["jni_symbol"]: m for m in mappings}
            self.assertIn("JNI_OnLoad", mapped_syms)
            self.assertEqual(mapped_syms["JNI_OnLoad"]["napi_registration"], "napi_module_register")
            self.assertIn("Java_com_example_harmony_NativeScanner_start_1scan", mapped_syms)
            self.assertEqual(
                mapped_syms["Java_com_example_harmony_NativeScanner_start_1scan"]["napi_symbol"],
                "Napi_NativeScanner_start_scan",
            )
            self.assertEqual(
                mapped_syms["Java_com_example_harmony_NativeScanner_start_1scan"]["js_export"],
                "start_scan",
            )

            # Check HM3xx scaffold & NAPI C++ stub contents
            stub_path = out_dir / "harmony-scaffold/utssdk/app-harmony/napi_bridge_stub.cpp"
            uts_path = out_dir / "harmony-scaffold/utssdk/app-harmony/index.uts"
            readme_path = out_dir / "harmony-scaffold/README-harmony-migration.md"
            self.assertTrue(stub_path.is_file())
            self.assertTrue(uts_path.is_file())
            self.assertTrue(readme_path.is_file())

            stub_text = stub_path.read_text(encoding="utf-8")
            self.assertIn("napi_module_register", stub_text)
            self.assertIn("napi_define_properties", stub_text)
            self.assertIn("napi_create_threadsafe_function", stub_text)
            self.assertIn("napi_call_threadsafe_function", stub_text)
            self.assertIn("napi_release_threadsafe_function", stub_text)
            self.assertIn("Napi_NativeScanner_start_scan", stub_text)
            self.assertIn("Napi_NativeScanner_stopScan", stub_text)

            uts_text = uts_path.read_text(encoding="utf-8")
            self.assertIn("UIAbilityContext", uts_text)
            self.assertIn("activeSubscriptionId", uts_text)
            self.assertIn("export function dispose()", uts_text)

            # Self-consistency: generated harmony-scaffold passes harmony-audit cleanly!
            pure_aar = root / "pure.aar"
            pure_aar.write_bytes(_build_jni_aar(symbols=None))
            self_check = audit_harmony_parity(
                pure_aar,
                plugin_dir=out_dir / "harmony-scaffold",
                native_src=out_dir / "harmony-scaffold/utssdk/app-harmony",
                fail_on="low",
            )
            self.assertEqual(self_check["status"], "pass", self_check["findings"])
            self.assertEqual(self_check["findings"], [])

    def test_medium_only_finding_respects_fail_on_high_vs_medium(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-hm-thresh-") as tmp:
            root = Path(tmp)
            aar_path = root / "pure.aar"
            aar_path.write_bytes(_build_jni_aar(symbols=None))
            cpp_dir = root / "reflect-only"
            cpp_dir.mkdir()
            (cpp_dir / "helper.cpp").write_text(
                "void helper(void* env) {\n"
                "  auto c = FindClass(env, \"Foo\");\n"
                "  auto m = GetMethodID(env, c, \"bar\", \"()V\");\n"
                "  CallVoidMethod(env, c, m);\n"
                "}\n",
                encoding="utf-8",
            )

            proc_high = _run_cli(
                "harmony-audit", str(aar_path), "--native-src", str(cpp_dir), "--format", "json", "--fail-on", "high"
            )
            self.assertEqual(proc_high.returncode, 0, proc_high.stderr)
            rep_high = json.loads(proc_high.stdout)
            self.assertEqual(rep_high["status"], "pass")
            self.assertEqual(rep_high["summary"]["by_rule"]["HM203"], 1)
            self.assertFalse(rep_high["findings"][0]["blocking"])

            proc_med = _run_cli(
                "harmony-audit", str(aar_path), "--native-src", str(cpp_dir), "--format", "json", "--fail-on", "medium"
            )
            self.assertEqual(proc_med.returncode, 1, proc_med.stderr)
            rep_med = json.loads(proc_med.stdout)
            self.assertEqual(rep_med["status"], "fail")
            self.assertTrue(rep_med["findings"][0]["blocking"])

    def test_napi_tsfn_without_release_flags_hm202(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-hm-tsfn-") as tmp:
            root = Path(tmp)
            aar_path = root / "pure.aar"
            aar_path.write_bytes(_build_jni_aar(symbols=None))
            cpp_dir = root / "napi-leak"
            cpp_dir.mkdir()
            (cpp_dir / "bridge.cpp").write_text(
                '#include "napi/native_api.h"\n'
                "void initCb(napi_env env, napi_value cb) {\n"
                "  napi_create_threadsafe_function(env, cb, nullptr, nullptr, 0, 1, nullptr, nullptr, nullptr, nullptr, &g_tsfn);\n"
                "}\n",
                encoding="utf-8",
            )
            rep = audit_harmony_parity(aar_path, native_src=cpp_dir, fail_on="high")
            self.assertEqual(rep["status"], "fail")
            self.assertEqual([f["rule_id"] for f in rep["findings"]], ["HM202"])

    def test_redaction_and_csp_zero_script_html_xss_escaping(self) -> None:
        tok_sk = "sk" + "-proj-12345678"
        tok_ghp = "ghp" + "_AbCdEf123456"
        tok_gpat = "github_pat" + "_11AA22BB33"
        tok_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        tok_gkey = "AIza" + "SyD1234567890"
        tok_slack = "-".join(("xoxb", "123456", "789012"))
        sample = (
            r"Path C:\Users\alice\sdk D:/Users/bob/proj /Users/charlie/a /home/dave/b "
            f"keys {tok_sk} {tok_ghp} {tok_gpat} {tok_aws} {tok_gkey} {tok_slack}"
        )
        redacted = redact_text(sample)
        for leaked in (
            "alice",
            "bob",
            "charlie",
            "dave",
            tok_sk,
            tok_ghp,
            tok_gpat,
            tok_aws,
            tok_gkey,
            tok_slack,
        ):
            self.assertNotIn(leaked, redacted)
        self.assertEqual(redacted.count("<USER_HOME>"), 4)
        self.assertEqual(redacted.count("<REDACTED_SECRET>"), 6)

        with tempfile.TemporaryDirectory(prefix="aar2uts-hm-xss-") as tmp:
            root = Path(tmp)
            # Filename containing a secret token prefix and HTML-special characters safe on Windows/POSIX
            aar_path = root / "sdk_sk-secret998877_'onclick'.aar"
            aar_path.write_bytes(_build_jni_aar(symbols=["Java_com_example_Demo_run<script>"]))
            out_dir = root / "xss-out"

            proc = _run_cli("harmony-audit", str(aar_path), "--out", str(out_dir), "--format", "text")
            self.assertEqual(proc.returncode, 1)
            self.assertNotIn("sk-secret998877", proc.stdout)
            self.assertIn("<REDACTED_SECRET>", proc.stdout)

            html_text = (out_dir / "report.html").read_text(encoding="utf-8")
            self.assertIn("script-src 'none'", html_text)
            self.assertNotIn("<script>", html_text.lower())
            self.assertIn("&lt;script&gt;", html_text)
            self.assertNotIn("sk-secret998877", html_text)
            self.assertNotIn("sk-secret998877", (out_dir / "report.json").read_text(encoding="utf-8"))
            self.assertNotIn("sk-secret998877", (out_dir / "report.md").read_text(encoding="utf-8"))
            self.assertNotIn(
                "sk-secret998877",
                (out_dir / "harmony-scaffold/utssdk/app-harmony/index.uts").read_text(encoding="utf-8"),
            )

        # Also verify exit-2 error redacts host user path and secret tokens in stderr JSON
        proc_err = _run_cli("harmony-audit", r"C:\Users\secretuser\ghp_abcdef123456\missing.aar")
        self.assertEqual(proc_err.returncode, 2)
        self.assertEqual(proc_err.stdout, "")
        self.assertNotIn("secretuser", proc_err.stderr)
        self.assertNotIn("ghp_abcdef123456", proc_err.stderr)
        self.assertIn("<USER_HOME>", proc_err.stderr)
        self.assertIn("<REDACTED_SECRET>", proc_err.stderr)

    def test_exit_2_unable_cases_and_create_only_overwrite_refusal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-hm-err-") as tmp:
            root = Path(tmp)
            valid_aar = root / "ok.aar"
            valid_aar.write_bytes(_build_jni_aar(symbols=None))
            corrupt_aar = root / "corrupt.aar"
            corrupt_aar.write_bytes(b"not a zip")
            bad_elf_aar = root / "badelf.aar"
            bad_elf_aar.write_bytes(
                build_aar_bytes(
                    manifest_bytes=_manifest_bytes(),
                    native_libs={"jni/arm64-v8a/libbad.so": b"NOT_ELF_BYTES"},
                )
            )
            empty_out = root / "already-exists"
            empty_out.mkdir()
            empty_plugin = root / "empty-plugin"
            empty_plugin.mkdir()
            valid_plugin = root / "valid-plugin"
            (valid_plugin / "utssdk").mkdir(parents=True)
            (valid_plugin / "utssdk/interface.uts").write_text("export interface Ok { ok: boolean }\n", encoding="utf-8")

            cases = [
                ("harmony-audit", str(root / "missing.aar")),
                ("harmony-audit", str(corrupt_aar)),
                ("harmony-audit", str(bad_elf_aar)),
                ("harmony-audit", str(valid_aar), "--out", str(empty_out)),
                ("harmony-audit", str(valid_aar), "--out", str(root / "no-parent" / "out")),
                ("harmony-audit", str(valid_aar), "--plugin-dir", str(root / "no-plugin")),
                ("harmony-audit", str(valid_aar), "--plugin-dir", str(empty_plugin)),
                ("harmony-audit", str(valid_aar), "--native-src", str(root / "no-cpp")),
                ("harmony-audit", str(valid_aar), "--plugin-dir", str(valid_plugin), "--out", str(valid_plugin / "nested-out")),
                ("harmony-audit", str(valid_aar), "--fail-on", "critical"),
            ]
            for args in cases:
                with self.subTest(args=args):
                    proc = _run_cli(*args)
                    self.assertEqual(proc.returncode, 2, f"Expected exit 2 for {args}, got {proc.returncode}")
                    self.assertEqual(proc.stdout, "")
                    err = json.loads(proc.stderr)
                    self.assertEqual(err["status"], "error")
                    self.assertIn("code", err["error"])

    def test_jni_symbol_parser_handles_overloads_and_escapes(self) -> None:
        m = parse_jni_symbol_to_napi(
            "Java_com_acme_sdk_Crypto_1Engine_sign_1bytes__Ljava_lang_String_2",
            source="jni/arm64-v8a/libcrypto.so",
        )
        self.assertEqual(m["java_class"], "com.acme.sdk.Crypto_Engine")
        self.assertEqual(m["java_method"], "sign_bytes")
        self.assertTrue(m["napi_symbol"].startswith("Napi_Crypto_Engine_sign_bytes"))
        self.assertEqual(m["napi_registration"], "napi_define_properties")

    def test_jar_input_supported(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aar2uts-hm-jar-") as tmp:
            jar_path = Path(tmp) / "helper.jar"
            jar_path.write_bytes(
                build_jar_bytes({
                    "com/example/Helper.class": build_class_bytes(
                        "com/example/Helper",
                        methods=[{"name": "ping", "descriptor": "()Ljava/lang/String;", "flags": ACC_PUBLIC}],
                    )
                })
            )
            proc = _run_cli("harmony-audit", str(jar_path), "--format", "json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            rep = json.loads(proc.stdout)
            self.assertEqual(rep["inputs"]["archive"]["archive_type"], "jar")
            self.assertEqual(rep["status"], "pass")


if __name__ == "__main__":
    unittest.main()
