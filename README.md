# aar2uts

[English](README.md) · [简体中文](README.zh-CN.md)

[![CI](https://github.com/LeeJUNhao791/aar2uts/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LeeJUNhao791/aar2uts/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/LeeJUNhao791/aar2uts)](https://github.com/LeeJUNhao791/aar2uts/releases/latest)
[![MIT License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Inspect Android `.aar` / `.jar` archives, scaffold uni-app UTS Android plugins, run a 4-dimensional SDK upgrade audit (`aar2uts upgrade`), audit HarmonyOS NEXT NAPI & ArkTS migration (`aar2uts harmony-audit`), gate **dual-platform `uni-app x` UTS parity across Android ↔ HarmonyOS NEXT (`aar2uts uts-parity`)**, and run the **Android WebView / DeepLink / H5↔UTS bridge security gate (`aar2uts bridge-audit`)** — using only Python 3.11+ standard library modules.

Current stable release: **v0.6.1**. See [CHANGELOG.md](CHANGELOG.md); `python -m aar2uts --version` reports the version.

### Android WebView, DeepLink & H5↔UTS Bridge Security Gate (`bridge-audit`)

![aar2uts bridge-audit 15-second offline terminal demo showing BR101-BR302 findings, hardened PASS exit 0, and create-only refusal exit 2](docs/assets/bridge-audit-demo.gif)

![aar2uts bridge-audit pipeline: BR1xx WebView/SSL & @JavascriptInterface, BR2xx Intent/DeepLink, and BR3xx H5<->UTS data/config gate](docs/assets/bridge-audit-demo.svg)

> **Offline static bridge security gate only**: `bridge-audit` runs 100% offline with Python 3.11+ stdlib only, inspects `<project-or-plugin-dir>` strictly read-only with symlink refusal, auto-redacts host user paths (`<USER_HOME>`) and secrets (`<REDACTED_SECRET>`), and emits create-only `report.json`, `report.md`, zero-script CSP `report.html` (with inline pure-SVG Bridge Attack Surface card), and standalone `bridge-audit.svg`. Static checks do not replace dynamic penetration testing or physical Android device validation. Demo output is captured verbatim from synthetic offline fixtures ([transcript](docs/assets/bridge-audit-transcript.txt), [demo script](examples/run_bridge_audit_demo.py)).

### Dual-Platform `uni-app x` UTS Parity Gate (`uts-parity`)

![aar2uts uts-parity 15-second offline terminal demo showing UP101-UP302 drift findings, clean PASS exit 0, and create-only refusal exit 2](docs/assets/uts-parity-demo.gif)

![aar2uts uts-parity pipeline: UP1xx export/contract parity, UP2xx Android/HarmonyOS permission symmetry, and UP3xx native ABI & 16 KB linkage](docs/assets/uts-parity-demo.svg)

> **Offline static parity gate only**: `uts-parity` runs 100% offline with Python 3.11+ stdlib only, inspects `<plugin-dir>` strictly read-only with symlink refusal, auto-redacts host user paths (`<USER_HOME>`) and secrets (`<REDACTED_SECRET>`), and refuses to overwrite `--out`. Passing static parity does not replace **HBuilderX + DevEco Studio** compilation or physical **Android + HarmonyOS NEXT** device testing. Demo output is captured verbatim from synthetic offline fixtures ([transcript](docs/assets/uts-parity-transcript.txt), [demo script](examples/run_uts_parity_demo.py)).

### HarmonyOS NEXT NAPI & UTS Parity Gate (`harmony-audit`)

![aar2uts harmony-audit 15-second offline terminal demo showing HM1xx/HM2xx findings, 1-to-1 JNI to NAPI mapping, HM3xx scaffold, PASS exit 0, and create-only exit 2](docs/assets/harmony-audit-demo.gif)

![aar2uts harmony-audit pipeline: HM1xx ArkTS strict typing, HM2xx JNI to Node-API audit, and HM3xx create-only scaffold](docs/assets/harmony-audit-demo.svg)

> **Static audit & scaffold draft only**: `harmony-audit` runs 100% offline with Python 3.11+ stdlib only, auto-redacts host user paths (`<USER_HOME>`) and secrets (`<REDACTED_SECRET>`), never mutates `--plugin-dir` or `--native-src`, and refuses to overwrite `--out`. Emitted `harmony-scaffold/` files must still be compiled in **DevEco Studio + HBuilderX** and validated on a **physical HarmonyOS NEXT device**. Demo output is captured verbatim from synthetic offline fixtures ([transcript](docs/assets/harmony-audit-transcript.txt), [demo script](examples/run_harmony_demo.py)).

### Android AAR Inspection, UTS Scaffold & 4-D Upgrade Audit

![aar2uts 15-second terminal demo showing inspect, generate, and 4-D upgrade audit](docs/assets/aar2uts-demo.gif)

![aar2uts static inspection, uni-app UTS scaffold generation, and 4-D upgrade audit pipeline](docs/assets/aar2uts-demo.svg)

> **Static inspection, scaffold & read-only upgrade previews only**: Core `aar2uts` needs zero third-party packages and zero JDK. Generated UTS scaffolds and `uts-migration.patch` previews embed `@UTSJS.keepAlive` and `activeSubscriptionId` staleness guards, and must still be compiled in an HBuilderX custom Android debug base and verified on a physical device. All bundled test fixtures are synthetic.

## Quick start

Requires **Python 3.11+**. Core commands run offline with zero pip dependencies from the repository root:

```sh
# 1. Inspect an .aar or .jar (prints structured JSON report)
python -m aar2uts inspect path/to/vendor-sdk.aar

# 2. Generate a new uni-app UTS plugin scaffold (refuses to overwrite existing --out)
python -m aar2uts generate path/to/vendor-sdk.aar --out path/to/new-uts-plugin --plugin-id vendor-sdk

# 3. Audit an SDK upgrade (old -> new) across 4 dimensions + UTS patch + droid-chaos draft
python -m aar2uts upgrade path/to/sdk-v1.aar path/to/sdk-v2.aar --out path/to/upgrade-audit \
  --plugin-dir path/to/existing-uts-plugin

# 4. Check the absolute current ELF64 state of local/explicitly resolved plugin AARs
python -m aar2uts audit-16k path/to/existing-uts-plugin --json

# 5. Gate HarmonyOS NEXT ArkTS/UTS + JNI->Node-API parity (strict exit 0/1/2)
python -m aar2uts harmony-audit path/to/vendor-sdk.aar \
  --plugin-dir path/to/existing-uts-plugin --native-src path/to/jni-cpp \
  --out path/to/harmony-audit-out --format text --fail-on high

# 6. Gate dual-platform Android <-> HarmonyOS NEXT UTS plugin parity (UP101-UP302, exit 0/1/2)
python -m aar2uts uts-parity examples/uts-dual-drift --require-harmony --out path/to/parity-out --format text
python -m aar2uts uts-parity examples/uts-dual-clean --require-harmony --json

# 7. Audit Android WebView, DeepLink & H5<->UTS bridges (BR101-BR302, exit 0/1/2)
python -m aar2uts bridge-audit examples/leaky-uts-bridge --out path/to/bridge-out --format text
python -m aar2uts bridge-audit examples/hardened-uts-bridge --format json

# 8. Run the self-contained offline demos & full unit test suite
python -B examples/run_bridge_audit_demo.py
python -B examples/run_uts_parity_demo.py
python -B examples/run_harmony_demo.py
python -B -m unittest discover -s tests -v
```

The pure-Python `.class` parser runs first. If it cannot parse a class, `inspect` / `generate` automatically tries JDK `javap` when available on `PATH`; otherwise it records a skipped-class warning. Optional `--javap` additionally requests javap inspection of successfully parsed classes. Review warnings and `parser_engine` fields; inspection coverage can differ between environments.

## Android WebView, DeepLink & H5↔UTS Bridge Security Gate (`bridge-audit`)

- **`BR1xx` — WebView & `@JavascriptInterface` Bridge Hardening**:
  - `BR101` (`high`): Flags `setAllowFileAccessFromFileURLs(true)`, `setAllowUniversalAccessFromFileURLs(true)`, `MIXED_CONTENT_ALWAYS_ALLOW`, and `onReceivedSslError` calling `handler.proceed()` in Kotlin/Java/UTS source and bundled `.aar`/`.jar` bytecode (`iconst_1`/`iconst_0` checks).
  - `BR102` (`high`): Flags `@JavascriptInterface` methods touching `Runtime.exec`, `ProcessBuilder`, `File`, `FileInputStream`, `ContentResolver`, `ClipboardManager`, or `SharedPreferences` without an origin/allowlist check, plus `@JavascriptInterface` annotations inside bundled `.aar`/`.jar` bytecode via `aar2uts/classfile.py`.
- **`BR2xx` — Intent Redirection & DeepLink / Component Hijacking**:
  - `BR201` (`high`): Flags `Intent.parseUri(..., URI_INTENT_SCHEME)` or incoming `getParcelableExtra` passed to `startActivity`/`startService`/`sendBroadcast` without clearing `component`/`selector` or verifying `resolveActivity` against an allowlist.
  - `BR202` (`high`): Flags `AndroidManifest.xml` HTTP/HTTPS `<data android:scheme=...>` missing `android:autoVerify="true"`, or exported `<activity>`/`<receiver>`/`<service>` missing `android:permission`.
- **`BR3xx` — `uni-app` H5↔UTS Data Exposure, Path Traversal & Config Compliance**:
  - `BR301` (`high`): Flags unguarded IMEI/OAID/MAC/ANDROID_ID/contacts/clipboard reads, unvalidated file path arguments vulnerable to `../` traversal, and dynamic reflection (`Class.forName`/`loadClass`/`getDeclaredMethod`) without an allowlist.
  - `BR302` (`high`/`medium`): Flags unjustified over-broad permissions (`MANAGE_EXTERNAL_STORAGE`, `READ_PHONE_STATE`, `REQUEST_INSTALL_PACKAGES`, etc.) or `usesCleartextTraffic="true"` in `utssdk/app-android/config.json` / `AndroidManifest.xml`.
- **Create-only reports & redaction**: `--format text|json|markdown|html`, plus create-only `--out <new-dir>` emitting `report.json`, `report.md`, zero-script CSP `report.html` (`script-src 'none'`, inline pure-SVG Bridge Attack Surface card), and standalone `bridge-audit.svg`.

## Dual-Platform `uni-app x` UTS Parity Gate (`uts-parity`)

See [`docs/uts-parity.md`](docs/uts-parity.md) for the complete `UP1xx`–`UP3xx` rule reference.

- **`UP1xx` — `interface.uts` ↔ `app-android/index.uts` & `app-harmony/index.uts` Export & Contract Parity**:
  - `UP101` (`high`): Exported functions, types, enums, or error-code constants (`ERR_*`) declared in `utssdk/interface.uts` are missing in `app-android/index.uts` or `app-harmony/index.uts` (or missing `app-harmony/index.uts` when `--require-harmony` is set).
  - `UP102` (`high`): Exported function contract drift between Android and HarmonyOS (`async`/`Promise` vs synchronous return, required parameter count mismatch, or missing `UniError`/`ERR_*` error-code handling).
- **`UP2xx` — Android ↔ HarmonyOS NEXT Permission & Manifest Symmetry**:
  - `UP201` (`high`): Sensitive Android permissions in `app-android/AndroidManifest.xml` or `app-android/config.json` (Bluetooth, Camera, Location, Microphone, Storage/Media, Contacts, Calendar, Sensors/Health, Biometrics) lack mapped `ohos.permission.*` entries in JSON5-parsed `app-harmony/module.json5` (`requestPermissions`), or vice versa.
  - `UP202` (`high`): HarmonyOS `user_grant` sensitive permissions in `module.json5` are missing AppGallery store-mandatory `reason` or `usedScene` (`abilities`, `when`) metadata.
- **`UP3xx` — Dual-Platform Native Binary ABI & Android 16 KB Linkage**:
  - `UP301` (`high`): Reuses `aar2uts/elf_check.py` on `app-android/libs/*.aar` and `*.so` to flag any 4 KB-aligned `arm64-v8a` / ELF64 native library (`PT_LOAD p_align < 16384`).
  - `UP302` (`high`): Audits `app-harmony/libs/*.har` (TAR/TGZ and ZIP formats, traversal/symlink-safe) and unpacked `*.so` to verify `arm64-v8a` parity against Android native `.so`s and flag unsupported/bloated legacy ABIs (`armeabi`, `armeabi-v7a`, `x86`, `x86_64`).
- **Create-only reports & redaction**: `--format text|json|markdown|html` (or `--json`), plus create-only `--out <new-dir>` emitting `uts-parity-report.json`, `uts-parity-report.md`, and zero-script CSP-hardened `uts-parity-report.html` (`script-src 'none'`), with automatic `<USER_HOME>` and `<REDACTED_SECRET>` redaction.

## HarmonyOS NEXT NAPI & UTS Parity Gate (`harmony-audit`)

See [`docs/harmony-audit.md`](docs/harmony-audit.md) for the complete rule reference.

- **`HM1xx` — UTS × ArkTS Strict Type & Concurrency Audit** (when `--plugin-dir` is given, read-only scan of `utssdk/**/*.uts` / `*.ts`):
  - `HM101` (`high`): Untyped or anonymous object literals returned or passed across UTS plugin boundaries without explicit `interface`/`type` annotations.
  - `HM102` (`high`): Dynamic JS/TS patterns banned by ArkTS AOT (`any`/`unknown`, untyped exported parameters, `eval(`, `new Function(`, `Object.assign(`, `delete`, `for..in`, dynamic bracket property writes).
  - `HM103` (`medium`/`high`): Android-only lifecycle/context coupling (`UTSAndroid`, `android.content.Context`, `Activity`, `Looper.getMainLooper`) without HarmonyOS `UIAbilityContext` parity, plus callback registration missing `activeSubscriptionId` staleness guard, `dispose()` teardown, or `@Sendable` notes.
- **`HM2xx` — Android `.so` ELF & C/C++ JNI → HarmonyOS Node-API (`napi_*`) Audit**:
  - `HM201` (`high`): Exported `JNI_OnLoad` / `Java_*` symbols in `.so` `.dynsym` (reusing `elf_check.py`) or C/C++ `JNIEXPORT` requiring `napi_module_register` + `napi_define_properties` — emits a deterministic **1-to-1 JNI → Node-API symbol mapping table**.
  - `HM202` (`high`): Async JNI threading (`AttachCurrentThread`, `DetachCurrentThread`, `JavaVM`, `NewGlobalRef`) or unreleased `napi_create_threadsafe_function` requiring **`napi_create_threadsafe_function`** + **`napi_call_threadsafe_function`** + explicit **`napi_release_threadsafe_function`** teardown.
  - `HM203` (`medium`): Dynamic JVM reflection (`FindClass`, `GetMethodID`, `GetFieldID`, `CallVoidMethod`, `CallObjectMethod`) requiring explicit NAPI extraction (`napi_get_named_property`, `napi_get_value_string_utf8`, `napi_create_object`).
  - Pure-Java AARs (`elf64_count == 0`, 0 `.so` entries) report `no_native_jni_surface` honestly without false alarms.
- **`HM3xx` — Create-Only HarmonyOS Scaffold & Reports** (`--out <new_dir>`, refuses overwrite with exit `2` / `E_OUTPUT_EXISTS`):
  - Emits `report.json`, `report.md`, zero-script CSP-hardened `report.html` (`script-src 'none'`), `harmony-scaffold/utssdk/app-harmony/index.uts` (`UIAbilityContext` + `activeSubscriptionId` + `dispose()`), `harmony-scaffold/utssdk/app-harmony/napi_bridge_stub.cpp` (when JNI symbols or `--native-src` exist), and `harmony-scaffold/README-harmony-migration.md`.
- **Mandatory redaction**: Host user paths (`C:\Users\*`, `D:/Users/*`, `/Users/*`, `/home/*`) -> `<USER_HOME>` and secret tokens (`sk-`, `ghp_`, `github_pat_`, `AKIA`, `AIza`, `xoxb-`) -> `<REDACTED_SECRET>` across stdout, stderr, reports, and scaffolds.

## What `aar2uts` checks on Android

[`audit-16k`](docs/audit-16k.md) adds an absolute current-state plugin AAR check, with archive/native hashes and optional Toolkit resolved dependency evidence. Its exits are 0 (specified scope passed), 1 (known failure) and 2 (incomplete, unsupported or no applicable ELF64 input). It does not change the relative `upgrade` exits below or verify final APK packaging/runtime.

1. **Archive & ZIP safety (`aar2uts/parser.py`)**:
   - Validates ZIP structure and CRCs, rejects zip-slip / unsafe entry paths and oversized archives, requires `AndroidManifest.xml` for `.aar` inputs, and records input SHA-256 snapshots.
2. **Manifest inspection & delta (`aar2uts/manifest.py`)**:
   - Parses text `AndroidManifest.xml` and compiled binary AXML (including resource-map and string-pool fallback) to extract `package`, `minSdkVersion`, `targetSdkVersion`, `<uses-permission>` / `<uses-permission-sdk-23>`, and `<activity>` / `<activity-alias>` / `<service>` / `<receiver>` / `<provider>` components.
3. **Pure-Python `.class` bytecode & callback surface (`aar2uts/classfile.py`)**:
   - Reads `0xCAFEBABE` class headers, constant pool (`Utf8`, `Class`, `NameAndType`, `Long`/`Double` 2-slot entries, `MethodHandle`, `InvokeDynamic`, `Module`), `MethodParameters`, access flags, `public`/`protected` constructors, methods, fields, and callback/listener interfaces (`Listener`, `Callback`, `Observer`, `Handler`, `Delegate`, etc.).
   - Maps JVM descriptors to TypeScript/UTS types (`string`, `number`, `boolean`, `void`, `Array<T>`, `any`).
4. **16 KB ELF `PT_LOAD` & JNI `.dynsym` audit (`aar2uts/elf_check.py`)**:
   - Inspects every `jni/<abi>/*.so` (and `lib/<abi>/*.so` in `upgrade` / `harmony-audit` / `uts-parity`) ELF32/ELF64 program header table for `PT_LOAD p_align >= 16384` and `(p_offset - p_vaddr) % p_align == 0`, and parses `.dynsym`/`.dynstr` for exported `JNI_OnLoad` / `Java_*` symbols.
   - Honestly reports `elf64_count == 0` (pure-Java AARs or 32-bit-only AARs) as `no_64bit_native_libs` rather than falsely claiming 16 KB verification.

## `aar2uts upgrade` workflow (`aar2uts/upgrade.py`)

```sh
python -m aar2uts upgrade <old_archive> <new_archive> --out <new_dir> [--plugin-dir <existing_uts_plugin>] [--allow-permission-additions]
```

`upgrade` checks four binary compatibility dimensions and writes six deterministic files into a brand-new `--out <new_dir>` (strictly refusing existing directories, even empty ones, with exit code `2` and `E_OUTPUT_EXISTS`):

| Output file | Purpose |
| --- | --- |
| `report.json` | Full structured 4-dimensional audit JSON (also printed to `stdout`) |
| `report.md` | PR-ready Markdown compatibility summary |
| `report.html` | Zero-script, CSP-hardened static HTML report |
| `uts-migration.patch` | **Read-only** unified diff preview preserving `@UTSJS.keepAlive` and `activeSubscriptionId` guards |
| `uts-migration-notes.md` | Migration checklist covering callbacks, methods, permissions, and `minSdkVersion` |
| `chaos-regression.json` | Valid `droid-chaos` Scenario v1 draft (`airgap_enable` -> `assert_airgap` -> `trim_memory` -> `process_kill` -> `logcat_wait`) |

- **Strictly read-only on `--plugin-dir`**: `aar2uts upgrade` inspects `<existing_uts_plugin>/utssdk/*` in read-only mode to preserve custom user types while generating `uts-migration.patch` and **never** modifies `<existing_uts_plugin>` in place.
- **No fabricated app IDs in `chaos-regression.json`**: Emits explicit `<REPLACE_WITH_APP_PACKAGE>` / `<REPLACE_WITH_LAUNCHER_ACTIVITY>` template markers (`package_name: "replace.with.app.package"`, `activity: ".REPLACE_WITH_LAUNCHER_ACTIVITY"`) requiring target app values before running `droid-chaos`.
- **`--allow-permission-additions`**: Downgrades newly added `<uses-permission>` entries from breaking (`exit 1`) to warnings (`exit 0` if no other breaking issues).

## Exit codes & JSON contract

| Exit code | Output stream | Meaning |
| --- | --- | --- |
| `0` | stdout | `inspect` passed (`pass` or `no_64bit_native_libs`), `generate` created the new scaffold, `upgrade` found no breaking issues, `audit-16k` passed, `harmony-audit` passed below `--fail-on`, or `uts-parity` passed with zero `UP1xx`–`UP3xx` issues |
| `1` | stdout | `inspect` detected 16 KB ELF64 failure/invalid ELF, `upgrade` detected breaking JVM/JNI/16 KB/manifest issues, `audit-16k` detected a failing ELF64 library, `harmony-audit` detected blocking `HM1xx`/`HM2xx` findings, or `uts-parity` detected `UP101`–`UP302` drift |
| `2` | stderr JSON | Invalid CLI arguments, missing/corrupt input, invalid ELF, symlink refusal, missing `--plugin-dir` or `--native-src`, missing `.aar` manifest, or existing `--out` path (`E_OUTPUT_EXISTS`) |

Stable error codes: `E_ARGUMENT`, `E_NOT_FOUND`, `E_ARCHIVE`, `E_OUTPUT_EXISTS`, `E_OUTPUT_PARENT`, `E_IO`, `E_PARSE`. See [the full design contract](docs/design/contract.md).

`generate` can return `0` and create a scaffold even when native alignment inspection fails. Check its `native_libs` and `warnings` fields; scaffold creation does not mean the SDK passed inspection. Use `inspect`, `audit-16k`, `upgrade`, `harmony-audit`, or `uts-parity` for CI gating.

## Generated UTS scaffold layout (`generate`)

Optional [`--thread-safe-callbacks`](docs/thread-safe-callbacks.md) creates a uni-app Vue 3 Android / HBuilderX 5.07 template for direct single-method void interfaces with zero or String parameters. Delivery uses the platform main dispatcher and rechecks the subscription inside each queued closure. Unsupported signatures (including synchronous return values) exit 2 before output creation; default generation is unchanged. This preview still requires SDK contract, HBuilderX and device verification.

`generate` requires a non-existent `--out` target (even an empty directory is refused with exit code `2`) whose parent directory already exists:

```text
<out>/
├── package.json
├── README-generated.md
└── utssdk/
    ├── interface.uts
    └── app-android/
        ├── config.json
        ├── index.uts
        └── libs/
            └── <copied-archive>.aar
```

For detected callback/listener interfaces and registration methods, `utssdk/app-android/index.uts` embeds `@UTSJS.keepAlive` and an `activeSubscriptionId` staleness guard (`const subscriptionId = ++activeSubscriptionId` and `if (subscriptionId !== activeSubscriptionId) return`, coordinated with [uniapp-uts-sdk-starter v0.3.0](https://github.com/LeeJUNhao791/uniapp-uts-sdk-starter)).

## Optional read-only MCP adapter

The core CLI requires no third-party packages. If you want optional local MCP stdio tools for coding agents:

```sh
pip install -r requirements-mcp.txt
python server.py
```

`server.py` uses a conditional `mcp==2.3.0` import and exposes three strictly read-only tools (`read_only_hint=True`, `open_world_hint=False`):

- `aar2uts_inspect(archive_path)` — returns `{exit_code, report}` from `python -B -m aar2uts inspect`.
- `aar2uts_upgrade_audit(old_archive, new_archive, allow_permission_additions=False)` — runs the 4-dimensional upgrade audit in memory (writes zero files) and returns `{exit_code, report}`.
- `aar2uts_harmony_audit(archive_path, plugin_dir=None, native_src=None, fail_on="high")` — runs the HarmonyOS NEXT NAPI & UTS parity gate in memory (writes zero files, auto-redacted) and returns `{exit_code, report}`.

See [SKILL.md](SKILL.md) for agent integration guidance.

## Scope & honest limits

- **Static analysis only**: `aar2uts` does not execute Android Gradle builds, DevEco Studio NAPI CMake builds, HBuilderX compilation, R8/ProGuard merging, JNI `RegisterNatives` loading, or emulator/device execution.
- **Type inference limits**: JVM bytecode without `-parameters` omits parameter names (defaulting to `arg0`, `arg1`, ...); non-primitive external Java parameters/returns map to `any` in `interface.uts` for manual refinement.
- **No overwrite guarantee**: `generate`, `upgrade`, `audit-16k`, `harmony-audit`, and `uts-parity` refuse existing `--out` targets, refuse symlinks in `uts-parity`, and never mutate `--plugin-dir` or `--native-src`.
- **Required downstream checks**: Compile generated/patched Android plugins in an HBuilderX custom debug base, compile HarmonyOS `harmony-scaffold/` drafts and `app-harmony/` plugins in DevEco Studio + HBuilderX, and verify on physical devices. Replace placeholder markers in `chaos-regression.json` before running `droid-chaos`.

## Contributing & license

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and [CHANGELOG.md](CHANGELOG.md). Released under the [MIT License](LICENSE).

See [PageGuard upgrade advisories / 16KB 升级建议](docs/pageguard.md) for native-byte hashes and supplier rebuild actions without changing upgrade exit semantics.
