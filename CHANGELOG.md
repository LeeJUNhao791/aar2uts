# Changelog

Dates are recorded in UTC.

## [v0.6.1](https://github.com/LeeJUNhao791/aar2uts/releases/tag/v0.6.1) - 2027-01-02

- Generate and commit self-contained offline visual demo assets for `aar2uts bridge-audit` (`docs/assets/bridge-audit-demo.gif`, `docs/assets/bridge-audit-demo.svg`, and `docs/assets/bridge-audit-transcript.txt`) via `python -B examples/run_bridge_audit_demo.py --write-assets`.
- Embed the `bridge-audit` animated terminal GIF, pipeline SVG diagram, and verbatim transcript link in both `README.md` and `README.zh-CN.md` with strict bilingual line-count parity.
- Bump version to `0.6.1` across package metadata, demo SVG title, and version regression tests.

## [v0.6.0](https://github.com/LeeJUNhao791/aar2uts/releases/tag/v0.6.0) - 2026-12-31

- Add `aar2uts bridge-audit <project-or-plugin-dir> [--format text|json|markdown|html] [--out <new-dir>]` (`aar2uts/bridge_audit.py`) — a 100% offline, Python 3.11+ standard-library **static security & compliance gate** for Android WebView `JavascriptInterface`, DeepLink / `intent://` redirection, and `uni-app` H5↔UTS native bridges with strict 3-state exits (`0` pass, `1` blocked findings, `2` error / invalid input / symlink refusal / existing `--out`):
  - **`BR1xx` (WebView & `@JavascriptInterface` Bridge Hardening)**: flags `setAllowFileAccessFromFileURLs(true)`, `setAllowUniversalAccessFromFileURLs(true)`, `MIXED_CONTENT_ALWAYS_ALLOW`, and `onReceivedSslError` calling `handler.proceed()` (`BR101`), plus unguarded `@JavascriptInterface` exposure touching `Runtime.exec`, `ProcessBuilder`, `File`, `FileInputStream`, `ContentResolver`, `ClipboardManager`, or `SharedPreferences` (`BR102`).
  - **`BR2xx` (Intent Redirection & DeepLink / Component Hijacking)**: flags `Intent.parseUri(..., URI_INTENT_SCHEME)` or incoming `getParcelableExtra` flowing to `startActivity`/`startService`/`sendBroadcast` without clearing `component`/`selector` or verifying `resolveActivity` allowlists (`BR201`), plus `AndroidManifest.xml` HTTP/HTTPS `<data android:scheme=...>` missing `android:autoVerify="true"` or exported `<activity>`/`<receiver>`/`<service>` lacking `android:permission` (`BR202`).
  - **`BR3xx` (`uni-app` H5↔UTS Data Exposure, Path Traversal & Config Compliance)**: flags unguarded IMEI/OAID/MAC/ANDROID_ID/contacts/clipboard reads, unvalidated file path arguments vulnerable to `../` traversal, and allowlist-less dynamic reflection (`Class.forName`/`loadClass`/`getDeclaredMethod`) (`BR301`), plus unjustified over-broad permissions (`MANAGE_EXTERNAL_STORAGE`, `READ_PHONE_STATE`, `REQUEST_INSTALL_PACKAGES`, etc.) or `usesCleartextTraffic="true"` in `config.json` / `AndroidManifest.xml` (`BR302`).
- Extend `aar2uts/classfile.py` with `inspect_class_bridge_surface()` (strictly backward-compatible) to scan bundled `.aar`/`.jar` bytecode for `RuntimeVisibleAnnotations` / `RuntimeInvisibleAnnotations` `@JavascriptInterface` exposure and exact `iconst_1`/`iconst_0` WebSettings/SslErrorHandler invocations.
- Enforce strictly read-only scanning with symlink refusal, automatic `<USER_HOME>` and `<REDACTED_SECRET>` redaction, HTML escaping, zero-script CSP (`script-src 'none'`), and create-only `--out` emitting `report.json`, `report.md`, `report.html` (with inline pure-SVG Bridge Attack Surface card), and standalone `bridge-audit.svg`.
- Add bundled synthetic offline fixtures (`examples/leaky-uts-bridge` using `.invalid` domains and triggering `BR101`–`BR302`, `examples/hardened-uts-bridge` passing exit `0`), reproducible demo script (`examples/run_bridge_audit_demo.py` with pure-stdlib animated GIF/SVG/transcript renderer), and comprehensive tests (`tests/test_bridge_audit.py`).
- Bump version to `0.6.0` across package metadata and regression tests.

## [v0.5.0](https://github.com/LeeJUNhao791/aar2uts/releases/tag/v0.5.0) - 2026-12-27

- Promote `aar2uts` from `v0.5.0-preview.1` to its first stable SemVer release (`__version__ = "0.5.0"`), coordinated with [`uniapp-uts-sdk-starter v0.3.0`](https://github.com/LeeJUNhao791/uniapp-uts-sdk-starter/releases/tag/v0.3.0).
- Consolidate all six 100% offline, Python 3.11+ standard-library static analysis and scaffold commands under the stable 3-state CLI exit contract (`0` pass, `1` blocking compliance/parity/compatibility failure, `2` unable/invalid input/symlink refusal/`E_OUTPUT_EXISTS`):
  - `inspect`: ZIP/AXML/JVM `.class` bytecode & callback inspection plus ELF64 16 KB `PT_LOAD` page alignment (`no_64bit_native_libs` reported honestly when `elf64_count == 0`).
  - `generate`: Create-only `uni_modules` Android UTS scaffold embedding `@UTSJS.keepAlive` and `activeSubscriptionId` staleness guards, plus opt-in `--thread-safe-callbacks` (uni-app Vue 3 Android / HBuilderX 5.07 single-method void/String interfaces).
  - `upgrade`: 4-dimensional SDK upgrade compatibility audit (`page_size_16kb`, `native_jni`, `jvm_api`, `manifest`), PageGuard native-byte SHA-256 advisories, strictly read-only `uts-migration.patch`, and `droid-chaos` Scenario v1 draft.
  - `audit-16k`: Absolute current-state plugin AAR ELF64 16 KB audit with archive/native SHA-256 attribution and deterministic JSON nesting depth guard (`_MAX_JSON_DEPTH = 256`).
  - `harmony-audit`: HarmonyOS NEXT ArkTS/UTS (`HM101`–`HM103`) & JNI → Node-API (`HM201`–`HM203`) parity gate, create-only `harmony-scaffold/` (`HM3xx`), and mandatory `<USER_HOME>` / `<REDACTED_SECRET>` redaction.
  - `uts-parity`: Dual-platform `uni-app x` Android ↔ HarmonyOS NEXT UTS parity gate (`UP101`–`UP302`: export/contract parity, Android/HarmonyOS permission & `user_grant` metadata symmetry, Android 16 KB ELF64 & HarmonyOS `.har`/`.so` `arm64-v8a` ABI linkage) with symlink refusal and create-only JSON/MD/CSP-HTML reports.
- Keep the optional decoupled read-only MCP stdio adapter (`server.py`, `mcp==2.3.0`) exposing `aar2uts_inspect`, `aar2uts_upgrade_audit`, and `aar2uts_harmony_audit` with zero file writes.
- Update bilingual documentation (`README.md` / `README.zh-CN.md` stable release badges and coordinated cross-links), `SECURITY.md` (`0.5.x` support and `uts-parity` scope), version regression tests, and `docs/assets/uts-parity-transcript.txt` / `docs/assets/uts-parity-demo.svg`.
- **Honest scope boundary**: Purely static offline analysis and review-only scaffolds/patches; does not replace HBuilderX / DevEco Studio / Gradle compilation or physical Android and HarmonyOS NEXT device validation.

## v0.5.0-preview.1 - 2026-12-23

- Add `aar2uts uts-parity <plugin-dir> [--format text|json|markdown|html] [--json] [--out <new-dir>] [--require-harmony]` (`aar2uts/uts_parity.py`) — a 100% offline, Python 3.11+ standard-library **dual-platform `uni-app x` UTS parity gate** across Android (`app-android/`, Kotlin/UTS + 16 KB `.aar`) and HarmonyOS NEXT (`app-harmony/`, ArkTS/UTS + `module.json5` + `.har`/`.so`) with strict 3-state exits (`0` pass, `1` parity/compliance fail, `2` unable/invalid dir/symlink refusal/existing `--out`):
  - **`UP1xx` (Export & Contract Parity)**: flags missing exported functions, types, enums, and error-code constants between `utssdk/interface.uts`, `app-android/index.uts`, and `app-harmony/index.uts` (`UP101`), plus `async`/`Promise` vs sync return drift, required parameter count mismatches, and missing `UniError`/`ERR_*` error-code handling (`UP102`).
  - **`UP2xx` (Permission & Manifest Symmetry)**: maps sensitive permissions across `app-android/AndroidManifest.xml` / `config.json` and JSON5-parsed `app-harmony/module.json5` (`requestPermissions`) across Bluetooth, Camera, Location, Microphone, Storage/Media, Contacts, Calendar, Sensors/Health, and Biometrics (`UP201`), and flags `user_grant` HarmonyOS permissions missing AppGallery-mandatory `reason` or `usedScene` metadata (`UP202`).
  - **`UP3xx` (Dual-Platform Native ABI & Android 16 KB Linkage)**: reuses `aar2uts/elf_check.py` to flag 4 KB-aligned 64-bit `.so` libraries inside `app-android/libs/*.aar` and `*.so` (`UP301`), and audits `app-harmony/libs/*.har` (TAR/TGZ and ZIP formats with traversal/symlink refusal) and unpacked `.so` binaries for `arm64-v8a` parity while flagging legacy/bloated ABIs (`armeabi`, `armeabi-v7a`, `x86`, `x86_64`) (`UP302`).
- Enforce strictly read-only scanning with symlink refusal, create-only `--out` emitting `uts-parity-report.json`, `uts-parity-report.md`, and zero-script CSP-hardened `uts-parity-report.html` (`script-src 'none'`), and automatic `<USER_HOME>` / `<REDACTED_SECRET>` redaction across stdout, stderr, and all reports.
- Add bundled synthetic offline fixtures (`examples/uts-dual-drift/` triggering `UP101`–`UP302`, `examples/uts-dual-clean/` passing exit `0`), reproducible demo script (`examples/run_uts_parity_demo.py`), 15-second terminal GIF/SVG/transcript (`docs/assets/uts-parity-demo.*`), `docs/uts-parity.md`, and comprehensive tests (`tests/test_uts_parity.py`) while preserving 100% backward compatibility with `inspect`, `generate`, `upgrade`, `audit-16k`, `harmony-audit`, and MCP tools.
- **Honest scope boundary**: Offline static parity gate only; does not replace HBuilderX / DevEco Studio compilation or physical Android and HarmonyOS NEXT device validation.

## v0.4.0-preview.1 - 2026-12-18

- Add `aar2uts harmony-audit <aar_or_jar> [--plugin-dir <existing_uts_plugin>] [--native-src <cpp_dir>] [--out <new_dir>] [--format text|json] [--fail-on high|medium|low]` (`aar2uts/harmony_audit.py`) — a 100% offline, Python 3.11+ standard-library **HarmonyOS NEXT NAPI & UTS Parity Gate** with strict 3-state exit contract (`0` pass, `1` fail, `2` unable):
  - **`HM1xx` (UTS × ArkTS Strict Type & Concurrency Audit)**: read-only scan of `utssdk/**/*.uts` and `*.ts` detecting untyped/anonymous object literals across UTS boundaries (`HM101`), ArkTS-banned dynamic patterns (`any`/`unknown`, untyped params, `eval`, `new Function`, `Object.assign`, `delete`, `for..in`, dynamic bracket property writes — `HM102`), and Android-only lifecycle/context assumptions (`UTSAndroid`, `android.content.Context`, `Activity`, `Looper.getMainLooper`) or callbacks missing `UIAbilityContext` / `activeSubscriptionId` / `dispose()` / `@Sendable` parity (`HM103`).
  - **`HM2xx` (Android `.so` ELF & C/C++ JNI → HarmonyOS Node-API Audit)**: reuses `aar2uts/elf_check.py` `.dynsym`/`.dynstr` symbol parsing plus comment/string-aware C/C++ scanning to flag exported `JNI_OnLoad`/`Java_*` surfaces with a deterministic 1-to-1 JNI → Node-API binding map (`HM201`), async JNI threading/GlobalRef primitives or unreleased `napi_create_threadsafe_function` requiring `napi_create_threadsafe_function` + `napi_call_threadsafe_function` + `napi_release_threadsafe_function` teardown (`HM202`), and dynamic JVM reflection (`FindClass`, `GetMethodID`, `Call*Method`) requiring NAPI property extraction (`HM203`). Pure-Java AARs (`elf64_count == 0`) report `no_native_jni_surface` honestly without false alarms.
  - **`HM3xx` (Create-Only HarmonyOS Parity Scaffold & Reports)**: under a brand-new `--out <new_dir>` (strictly refusing existing paths with exit `2` / `E_OUTPUT_EXISTS`), emits `report.json`, `report.md`, zero-script CSP-hardened `report.html` (`script-src 'none'`), typed `harmony-scaffold/utssdk/app-harmony/index.uts` (`UIAbilityContext` + `activeSubscriptionId` + `dispose()`), `harmony-scaffold/utssdk/app-harmony/napi_bridge_stub.cpp` (when JNI symbols or native sources exist), and `harmony-scaffold/README-harmony-migration.md`.
- Enforce automatic redaction of host user home paths (`<USER_HOME>`) and secret token prefixes (`<REDACTED_SECRET>`) across `harmony-audit` stdout, stderr, JSON/Markdown/HTML reports, and generated scaffold files.
- Add strictly read-only MCP tool `aar2uts_harmony_audit(archive_path, plugin_dir=None, native_src=None, fail_on="high")` to `server.py` (writes zero files) while preserving 100% backward compatibility for `inspect`, `generate`, `upgrade`, `audit-16k`, `aar2uts_inspect`, and `aar2uts_upgrade_audit`.
- Add deterministic JSON nesting-depth guard (`_MAX_JSON_DEPTH = 256`) in `aar2uts/audit16k.py` for consistent behavior across Python 3.11 and 3.12+.
- Add offline synthetic demo (`examples/run_harmony_demo.py`), terminal demo GIF/SVG/transcript (`docs/assets/harmony-audit-demo.*`), `docs/harmony-audit.md`, and comprehensive tests (`tests/test_harmony_audit.py`, updated `tests/test_mcp_contract.py`).
- **Honest scope boundary**: Static audit and scaffold draft generation only; requires DevEco Studio + HBuilderX compilation and physical HarmonyOS NEXT device validation.

## v0.3.0-preview.2 - 2026-12-15

- Keep the active listener when a second primitive boolean registration returns false or throws under `generate --thread-safe-callbacks`. Regenerate the plugin to pick up this fix.
- Cover callbacks emitted during registration, rejected listeners and invalidation during registration with a deterministic dispatcher. Default generation and synchronous upgrade previews are unchanged.

## v0.3.0-preview.1 - 2026-12-12

- Add the absolute `audit-16k <plugin-dir> --json` command for local and explicitly resolved AAR bytes, with plugin/container/native hashes, supplied-origin evidence and supplier rebuild actions. Its exits are pass 0, fail 1 and unable 2 (including no applicable ELF64); incomplete scope blocks even when partial failures are visible. Existing relative upgrade/MCP contracts are unchanged.
- Add opt-in `generate --thread-safe-callbacks` for direct single-method void/String interfaces on the uni-app Vue 3 Android / HBuilderX 5.07 template baseline. Retain keepAlive/tokens and recheck the token inside queued main-dispatch delivery. Unsupported/unknown signatures fail before output creation; default generation is unchanged.
- Add synthetic input, actual module-CLI and deterministic mock scheduler regressions. Final APK/RELRO, dependency-graph authenticity, UTS compilation and physical-device bridge behavior remain separate validation layers.

## v0.2.0-preview.2 - 2026-12-07

- Report the same source version in MCP initialization metadata, CLI output and upgrade reports.

- Restore Python 3.11 import compatibility for the ABI mismatch message and reject duplicate ZIP member names before native hash attribution.

- Add native-entry SHA-256 and additive `pageguard` upgrade advice with archive/native hashes, supplier rebuild actions and explicit unknown origin/runtime boundaries. Existing upgrade flags, six artifacts and regression-based exit codes are unchanged.

## [v0.2.0-preview.1](https://github.com/LeeJUNhao791/aar2uts/releases/tag/v0.2.0-preview.1) - 2026-12-03

- Add `aar2uts upgrade <old_archive> <new_archive> --out <new_dir> [--plugin-dir <existing_uts_plugin>] [--allow-permission-additions]` (`aar2uts/upgrade.py`) performing a 4-dimensional pure-Python static upgrade audit across:
  - **ELF64 16 KB page alignment (`page_size_16kb`)**: detects regressions (`>=16384 -> <16384`), newly introduced unaligned/non-congruent 64-bit `.so` files, and invalid ELF binaries while honestly reporting `elf64_count == 0` as `no_64bit_native_libs`.
  - **JNI native symbols & ABIs (`native_jni`)**: parses `.dynsym`/`.dynstr` via `aar2uts/elf_check.py` to detect removed `JNI_OnLoad` / `Java_*` symbols, removed ABIs/libraries, and ABI mismatches (flagging non-JNI symbol removals as transparent warnings).
  - **JVM public/protected API (`jvm_api`)**: enhances `aar2uts/classfile.py` (`parse_class_api_surface`) to audit removed public classes, removed/narrowed `public` and `protected` methods/fields, method signature/descriptor changes, class/member modifier hardening, and newly added interface abstract methods.
  - **AndroidManifest delta (`manifest`)**: enhances `aar2uts/manifest.py` (`parse_manifest_for_upgrade`) across text XML and binary AXML (with resource-map fallback) to detect added `<uses-permission>` entries (downgradable to warnings with `--allow-permission-additions`), newly `android:exported="true"` components across `activity`/`activity-alias`/`service`/`receiver`/`provider`, and `minSdkVersion`/`targetSdkVersion` shifts.
- Add strictly read-only UTS bridge migration preview (`uts-migration.patch` + `uts-migration-notes.md`), comparing `<new_archive>` against `<existing_uts_plugin>/utssdk/*` (when `--plugin-dir` is given, never modifying `--plugin-dir`) or the baseline derived from `<old_archive>`, preserving `@UTSJS.keepAlive` and `activeSubscriptionId` staleness guard skeletons.
- Add `droid-chaos` Scenario v1 draft generator (`chaos-regression.json`) tailored to manifest/callback deltas with explicit `<REPLACE_WITH_APP_PACKAGE>` / `<REPLACE_WITH_LAUNCHER_ACTIVITY>` template placeholders and embedded strict Schema v1 validation (`validate_chaos_scenario_v1`), plus `report.json`, `report.md`, and zero-script CSP-hardened `report.html` under non-overwriting `--out <new_dir>` (`E_OUTPUT_EXISTS` exit `2`).
- Add strictly read-only `aar2uts_upgrade_audit(old_archive, new_archive, allow_permission_additions=False)` to optional `server.py` MCP adapter (via `aar2uts/_upgrade_readonly.py`, zero files written) and expand `tests/test_upgrade.py`, `tests/test_mcp_contract.py`, and `tests/fixtures_builder.py`.
- **Honest scope boundaries**: Static analysis only — does not run Gradle, R8/ProGuard, JNI `RegisterNatives`, HBuilderX compilation, or physical device execution; `chaos-regression.json` is a template draft requiring real target app values before running `droid-chaos`.

## v0.1.0-preview.1 - 2026-11-30

- Add pure-Python 3.11+ standard-library Android `.aar` / `.jar` static inspection (`aar2uts inspect`), validating ZIP structure/paths and inspecting `AndroidManifest.xml` (text XML and binary AXML string-pool fallback), JVM `.class` bytecode (`0xCAFEBABE`), callback/listener interfaces, and ELF32/ELF64 `PT_LOAD` `p_align >= 16384` (reporting `elf64_count == 0` honestly as `no_64bit_native_libs`).
- Add create-only uni-app UTS Android plugin scaffold generator (`aar2uts generate <aar_or_jar> --out <new_dir> [--plugin-id <id>]`), emitting `package.json`, `utssdk/interface.uts`, `utssdk/app-android/index.uts`, `utssdk/app-android/config.json`, `utssdk/app-android/libs/<archive>`, and `README-generated.md` with `@UTSJS.keepAlive` and `activeSubscriptionId` staleness guard skeletons, strictly refusing to overwrite existing output paths (exit code `2`).
- Add optional decoupled read-only MCP stdio adapter (`server.py` exposing `aar2uts_inspect`, pinned in `requirements-mcp.txt` at `mcp==2.3.0`) and `SKILL.md`.
- Add pure-Python synthetic `.class`, ELF32/ELF64, binary AXML, `.jar`, and `.aar` fixture builders and `unittest` test suite covering manifest, bytecode, ELF alignment, scaffold generation, CLI exit codes, and MCP contract parity.
