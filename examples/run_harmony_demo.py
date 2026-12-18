#!/usr/bin/env python3
"""Self-contained offline demo for `aar2uts harmony-audit` (v0.4.0-preview.1).

Builds purely synthetic AAR, UTS plugin, and C++ JNI/NAPI fixtures in a temporary
directory, executes the real `python -B -m aar2uts harmony-audit` CLI across:
  1. Legacy Android JNI + UTS plugin -> FAIL (exit 1) + create-only HM3xx scaffold
  2. Hardened ArkTS + Node-API parity -> PASS (exit 0)
  3. Create-only overwrite refusal -> UNABLE (exit 2, E_OUTPUT_EXISTS)

Zero third-party dependencies, zero network access, zero real host paths emitted.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aar2uts.classfile import ACC_ABSTRACT, ACC_INTERFACE, ACC_PUBLIC
from aar2uts.elf_check import STB_GLOBAL, STT_FUNC, STV_DEFAULT
from aar2uts.harmony_audit import redact_text
from tests.fixtures_builder import build_aar_bytes, build_class_bytes, build_elf_bytes


def _manifest(pkg: str) -> bytes:
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{pkg}">'
        '<uses-sdk android:minSdkVersion="24" />'
        "</manifest>"
    ).encode("utf-8")


def _build_synthetic_aar(*, jni_symbols: list[str] | None) -> bytes:
    listener = build_class_bytes(
        "com/example/scanner/ScanListener",
        access_flags=ACC_PUBLIC | ACC_INTERFACE | ACC_ABSTRACT,
        methods=[{"name": "onScan", "descriptor": "(Ljava/lang/String;)V", "flags": ACC_PUBLIC | ACC_ABSTRACT}],
    )
    client = build_class_bytes(
        "com/example/scanner/NativeScanner",
        methods=[
            {"name": "<init>", "descriptor": "()V", "flags": ACC_PUBLIC},
            {"name": "startScan", "descriptor": "(Lcom/example/scanner/ScanListener;)Z", "flags": ACC_PUBLIC},
            {"name": "stopScan", "descriptor": "()V", "flags": ACC_PUBLIC},
        ],
    )
    libs: dict[str, bytes] = {}
    if jni_symbols:
        syms = [(sym, STB_GLOBAL, STT_FUNC, STV_DEFAULT, 1) for sym in jni_symbols]
        libs["jni/arm64-v8a/libscanner_jni.so"] = build_elf_bytes(
            elf_class=64,
            e_machine=183,
            pt_load_aligns=[16384],
            symbols=syms,
        )
    return build_aar_bytes(
        manifest_bytes=_manifest("com.example.scanner"),
        classes={
            "com/example/scanner/ScanListener.class": listener,
            "com/example/scanner/NativeScanner.class": client,
        },
        native_libs=libs,
    )


def _run_harmony_cli(args: list[str], tmp_root: Path) -> tuple[int, str, str]:
    env = dict(os.environ)
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{ROOT}{os.pathsep}{existing}" if existing else str(ROOT)
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "aar2uts", "harmony-audit", *args],
        cwd=ROOT,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        env=env,
    )

    def _clean(text: str) -> str:
        out = redact_text(text)
        candidates = {
            str(tmp_root),
            tmp_root.as_posix(),
            str(tmp_root).replace("\\", "\\\\"),
            redact_text(str(tmp_root)),
            redact_text(tmp_root.as_posix()),
            redact_text(str(tmp_root)).replace("\\", "\\\\"),
        }
        for needle in sorted(candidates, key=len, reverse=True):
            if needle:
                out = out.replace(needle, "<DEMO_TMP>")
        out = out.replace("<DEMO_TMP>\\\\", "<DEMO_TMP>/").replace("<DEMO_TMP>\\", "<DEMO_TMP>/")
        return redact_text(out).strip()

    return proc.returncode, _clean(proc.stdout), _clean(proc.stderr)


def run_demo() -> str:
    sections: list[str] = []
    with tempfile.TemporaryDirectory(prefix="aar2uts-harmony-demo-") as tmp:
        root = Path(tmp)

        # --- Synthetic Scenario 1: Legacy Android JNI + UTS Plugin (FAIL -> exit 1) ---
        legacy_aar = root / "vendor-scanner-legacy.aar"
        legacy_aar.write_bytes(
            _build_synthetic_aar(
                jni_symbols=[
                    "JNI_OnLoad",
                    "Java_com_example_scanner_NativeScanner_startScan",
                    "Java_com_example_scanner_NativeScanner_stopScan",
                ]
            )
        )
        legacy_plugin = root / "legacy-uts-plugin"
        (legacy_plugin / "utssdk/app-android").mkdir(parents=True)
        (legacy_plugin / "utssdk/interface.uts").write_text(
            "export function initScanner(opts: { mode: string }) {\n"
            "  return { ready: true }\n"
            "}\n",
            encoding="utf-8",
        )
        (legacy_plugin / "utssdk/app-android/index.uts").write_text(
            "export function startLegacyScan(payload: any) {\n"
            "  const act = UTSAndroid.getUniActivity()\n"
            "  const cfg = Object.assign({}, payload)\n"
            "  cfg['mode'] = 'fast'\n"
            "  return { act, cfg }\n"
            "}\n"
            "@UTSJS.keepAlive\n"
            "export function registerScanListener(cb: (data: string) => void): void {\n"
            "  cb('started')\n"
            "}\n",
            encoding="utf-8",
        )
        legacy_cpp = root / "legacy-jni-src"
        legacy_cpp.mkdir()
        (legacy_cpp / "scanner_jni.cpp").write_text(
            "#include <jni.h>\n"
            "static JavaVM* g_vm = nullptr;\n"
            "static jobject g_listener = nullptr;\n"
            "JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {\n"
            "  g_vm = vm;\n"
            "  return JNI_VERSION_1_6;\n"
            "}\n"
            "JNIEXPORT void JNICALL Java_com_example_scanner_NativeScanner_startScan(JNIEnv* env, jobject, jobject cb) {\n"
            "  g_listener = env->NewGlobalRef(cb);\n"
            "  JNIEnv* worker = nullptr;\n"
            "  g_vm->AttachCurrentThread(&worker, nullptr);\n"
            "  jclass cls = worker->FindClass(\"com/example/scanner/ScanListener\");\n"
            "  jmethodID mid = worker->GetMethodID(cls, \"onScan\", \"(Ljava/lang/String;)V\");\n"
            "  worker->CallVoidMethod(g_listener, mid, nullptr);\n"
            "  g_vm->DetachCurrentThread();\n"
            "}\n",
            encoding="utf-8",
        )

        out_dir = root / "harmony-audit-out"
        code1, out1, err1 = _run_harmony_cli(
            [
                str(legacy_aar),
                "--plugin-dir",
                str(legacy_plugin),
                "--native-src",
                str(legacy_cpp),
                "--out",
                str(out_dir),
                "--format",
                "text",
            ],
            root,
        )
        assert code1 == 1 and not err1, (code1, out1, err1)
        sections.append(
            "$ python -m aar2uts harmony-audit vendor-scanner-legacy.aar \\\n"
            "    --plugin-dir legacy-uts-plugin --native-src legacy-jni-src --out harmony-audit-out\n"
            f"{out1}\n"
            f"[exit_code={code1}]"
        )

        # --- Synthetic Scenario 2: Hardened ArkTS + Node-API Parity (PASS -> exit 0) ---
        ready_aar = root / "vendor-scanner-harmony-ready.aar"
        ready_aar.write_bytes(_build_synthetic_aar(jni_symbols=None))
        hardened_plugin = root / "hardened-uts-plugin"
        (hardened_plugin / "utssdk/app-android").mkdir(parents=True)
        (hardened_plugin / "utssdk/app-harmony").mkdir(parents=True)
        (hardened_plugin / "utssdk/interface.uts").write_text(
            "export interface ScanOptions {\n"
            "  mode: string\n"
            "}\n"
            "export interface ScanStatus {\n"
            "  ok: boolean\n"
            "  code: number\n"
            "}\n",
            encoding="utf-8",
        )
        (hardened_plugin / "utssdk/app-harmony/index.uts").write_text(
            "import common from '@kit.AbilityKit'\n"
            "import { ScanOptions, ScanStatus } from '../interface.uts'\n"
            "let abilityCtx: common.UIAbilityContext | null = null\n"
            "let activeSubscriptionId: number = 0\n"
            "export function initHarmony(ctx: common.UIAbilityContext): void {\n"
            "  abilityCtx = ctx\n"
            "}\n"
            "// @Sendable callback guard paired with NAPI threadsafe dispatch\n"
            "export function registerScan(opts: ScanOptions, onEvent: (s: ScanStatus) => void): ScanStatus {\n"
            "  const subscriptionId: number = ++activeSubscriptionId\n"
            "  const status: ScanStatus = { ok: abilityCtx !== null && opts.mode.length > 0, code: 0 }\n"
            "  if (subscriptionId === activeSubscriptionId) {\n"
            "    onEvent(status)\n"
            "  }\n"
            "  return status\n"
            "}\n"
            "export function dispose(): void {\n"
            "  activeSubscriptionId++\n"
            "  abilityCtx = null\n"
            "}\n",
            encoding="utf-8",
        )
        hardened_cpp = root / "hardened-napi-src"
        hardened_cpp.mkdir()
        (hardened_cpp / "scanner_napi.cpp").write_text(
            '#include "napi/native_api.h"\n'
            "static napi_threadsafe_function g_tsfn = nullptr;\n"
            "static napi_value NapiStartScan(napi_env env, napi_callback_info info) {\n"
            "  size_t argc = 1;\n"
            "  napi_value args[1] = { nullptr };\n"
            "  napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);\n"
            "  napi_value prop = nullptr;\n"
            '  napi_get_named_property(env, args[0], "mode", &prop);\n'
            "  napi_create_threadsafe_function(env, args[0], nullptr, nullptr, 0, 1, nullptr, nullptr, nullptr, nullptr, &g_tsfn);\n"
            "  napi_call_threadsafe_function(g_tsfn, nullptr, napi_tsfn_nonblocking);\n"
            "  napi_value out = nullptr;\n"
            "  napi_create_object(env, &out);\n"
            "  return out;\n"
            "}\n"
            "static napi_value NapiDispose(napi_env env, napi_callback_info) {\n"
            "  if (g_tsfn != nullptr) {\n"
            "    napi_release_threadsafe_function(g_tsfn, napi_tsfn_abort);\n"
            "    g_tsfn = nullptr;\n"
            "  }\n"
            "  napi_value undef = nullptr;\n"
            "  napi_get_undefined(env, &undef);\n"
            "  return undef;\n"
            "}\n"
            "static napi_value Init(napi_env env, napi_value exports) {\n"
            "  napi_property_descriptor desc[] = {\n"
            '    { "startScan", nullptr, NapiStartScan, nullptr, nullptr, nullptr, napi_default, nullptr },\n'
            '    { "dispose", nullptr, NapiDispose, nullptr, nullptr, nullptr, napi_default, nullptr },\n'
            "  };\n"
            "  napi_define_properties(env, exports, 2, desc);\n"
            "  return exports;\n"
            "}\n"
            "static napi_module g_mod = { 1, 0, nullptr, Init, \"scanner_napi\", nullptr, { 0 } };\n"
            'extern "C" __attribute__((constructor)) void RegisterScannerNapi(void) { napi_module_register(&g_mod); }\n',
            encoding="utf-8",
        )

        code2, out2, err2 = _run_harmony_cli(
            [
                str(ready_aar),
                "--plugin-dir",
                str(hardened_plugin),
                "--native-src",
                str(hardened_cpp),
                "--format",
                "text",
            ],
            root,
        )
        assert code2 == 0 and not err2, (code2, out2, err2)
        sections.append(
            "$ python -m aar2uts harmony-audit vendor-scanner-harmony-ready.aar \\\n"
            "    --plugin-dir hardened-uts-plugin --native-src hardened-napi-src\n"
            f"{out2}\n"
            f"[exit_code={code2}]"
        )

        # --- Synthetic Scenario 3: Create-Only Overwrite Refusal (UNABLE -> exit 2) ---
        code3, out3, err3 = _run_harmony_cli(
            [str(legacy_aar), "--out", str(out_dir)],
            root,
        )
        assert code3 == 2 and not out3 and "E_OUTPUT_EXISTS" in err3, (code3, out3, err3)
        sections.append(
            "$ python -m aar2uts harmony-audit vendor-scanner-legacy.aar --out harmony-audit-out\n"
            f"{err3}\n"
            f"[exit_code={code3}]"
        )

    header = (
        "# aar2uts v0.4.0-preview.1 — Offline HarmonyOS NEXT NAPI & UTS Parity Gate Demo Transcript\n"
        "# Generated from purely synthetic in-memory fixtures (offline stdlib CLI, zero real host paths).\n"
    )
    return header + "\n" + ("\n\n" + "=" * 78 + "\n\n").join(sections) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run offline aar2uts harmony-audit synthetic demo.")
    parser.add_argument(
        "--write-transcript",
        default=None,
        help="Optional path to write the verbatim redacted transcript.",
    )
    args = parser.parse_args(argv)
    transcript = run_demo()
    if args.write_transcript:
        out_path = Path(args.write_transcript)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(transcript, encoding="utf-8", newline="\n")
    print(transcript, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
