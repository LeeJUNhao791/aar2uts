# `aar2uts harmony-audit` — HarmonyOS NEXT NAPI & UTS Parity Gate

```sh
python -m aar2uts harmony-audit <aar_or_jar> \
  [--plugin-dir <existing_uts_plugin>] \
  [--native-src <cpp_dir>] \
  [--out <new_dir>] \
  [--format text|json] \
  [--fail-on high|medium|low]
```

`harmony-audit` performs a deterministic, 100% offline static migration audit of Android `.aar`/`.jar` archives, existing uni-app UTS plugins, and C/C++ JNI native sources for **HarmonyOS NEXT (ArkTS + Node-API)** parity using **Python 3.11+ standard library only** (zero pip dependencies, zero JDK/DevEco Studio/HBuilderX required).

## Strict 3-State Exit Contract

| Exit code | Status | Output stream | Meaning |
| --- | --- | --- | --- |
| `0` | `pass` | stdout (`text` or `json`) | Audit completed with zero blocking findings at or above `--fail-on` threshold (default `high`). Pure-Java AARs with `elf64_count == 0` pass honestly without false alarms. |
| `1` | `fail` | stdout (`text` or `json`) | Audit completed and detected one or more blocking `HM1xx` or `HM2xx` findings at or above `--fail-on`. |
| `2` | `unable` / `error` | stderr JSON | Invalid CLI arguments, missing/corrupt/unsafe archive, invalid ELF `.so`, missing `--plugin-dir` or `--native-src`, or existing `--out` path (`E_OUTPUT_EXISTS`, strictly create-only). |

## Rule Families (`HM1xx` – `HM3xx`)

### `HM1xx` — UTS × ArkTS Strict Type & Concurrency Audit (`--plugin-dir`)

Scans `utssdk/**/*.uts` and `utssdk/**/*.ts` strictly **read-only** (never mutates `--plugin-dir`):

- **`HM101` (`high`)**: Untyped or anonymous object literals returned or passed across UTS plugin boundaries without an explicit named `interface`/`type` annotation (fails ArkCompiler strict structural typing: `arkts-no-untyped-obj-literals`, `arkts-no-obj-literals-as-types`).
- **`HM102` (`high`)**: Dynamic JS/TS patterns banned by ArkTS AOT — `any` / `unknown` annotations or casts, untyped exported parameters, `eval(`, `new Function(`, `Object.assign(`, `delete`, `for..in`, and dynamic bracket property mutations (`obj[key] = ...`).
- **`HM103` (`medium` / `high`)**: Android-only lifecycle/context coupling (`UTSAndroid`, `android.content.Context`, `Activity`, `Looper.getMainLooper`) without a HarmonyOS `UIAbilityContext` counterpart (`utssdk/app-harmony/`) or `#ifdef APP-HARMONY` guard, plus cross-thread callback registration (`@UTSJS.keepAlive`, `register*`, `add*Listener`) missing `activeSubscriptionId` staleness token, `dispose()` teardown, or `@Sendable` concurrency parity.

### `HM2xx` — Android `.so` ELF & C/C++ JNI → HarmonyOS Node-API (`napi_*`) Audit

Reuses `aar2uts/elf_check.py` to inspect `.dynsym`/`.dynstr` exported `JNI_OnLoad` / `Java_*` symbols inside `<aar_or_jar>` `.so` binaries, and scans `.c`/`.cc`/`.cpp`/`.h`/`.hpp` files when `--native-src` is supplied:

- **`HM201` (`high`)**: Exported `JNI_OnLoad` / `Java_*` symbols in `.so` binaries or `JNIEXPORT` in C/C++ sources requiring explicit HarmonyOS `napi_module_register` + `napi_define_properties` static bindings. Produces a deterministic **1-to-1 JNI → Node-API symbol mapping table**.
- **`HM202` (`high`)**: Async JNI threading & GlobalRef retention (`AttachCurrentThread`, `DetachCurrentThread`, `JavaVM`, `NewGlobalRef`) — or `napi_create_threadsafe_function` missing `napi_release_threadsafe_function` — requiring HarmonyOS **`napi_create_threadsafe_function`** + **`napi_call_threadsafe_function`** + explicit **`napi_release_threadsafe_function`** teardown to prevent UAF crashes.
- **`HM203` (`medium`)**: Dynamic JVM reflection (`FindClass`, `GetMethodID`, `GetFieldID`, `CallVoidMethod`, `CallObjectMethod`, etc.) requiring HarmonyOS NAPI explicit property extraction (`napi_get_named_property`, `napi_get_value_string_utf8`, `napi_create_object`).
- Pure-Java AARs (`elf64_count == 0`, `0 .so` entries) are honestly reported as `no_native_jni_surface` with zero false alarms.

### `HM3xx` — Read-Only HarmonyOS Parity Scaffold (`--out <new_dir>`)

Strictly **create-only** (refuses any existing directory — even empty — or symlink with exit `2` / `E_OUTPUT_EXISTS`, and refuses output paths inside `--plugin-dir` or `--native-src`):

| File | Purpose |
| --- | --- |
| `report.json` | Redacted structured audit JSON + 1-to-1 JNI → NAPI mapping + findings |
| `report.md` | Concise Markdown migration checklist |
| `report.html` | Zero-script, CSP-hardened (`script-src 'none'`), HTML-escaped static report |
| `harmony-scaffold/utssdk/app-harmony/index.uts` | Explicitly typed ArkTS/UTS parity draft (`common.UIAbilityContext` + `activeSubscriptionId` guard + `dispose()`) |
| `harmony-scaffold/utssdk/app-harmony/napi_bridge_stub.cpp` | Emitted when JNI symbols or `--native-src` exist: `napi_module_register`, `napi_define_properties`, `napi_create_threadsafe_function` / `napi_release_threadsafe_function` teardown skeleton |
| `harmony-scaffold/README-harmony-migration.md` | Step-by-step migration checklist and honest verification boundaries |

## Mandatory Redaction

All output surfaces (`stdout`, `stderr`, `report.json`, `report.md`, `report.html`, and every file under `harmony-scaffold/`) automatically redact:

- Host user home paths (`C:\Users\*`, `D:/Users/*`, `/Users/*`, `/home/*`) -> `<USER_HOME>`
- Secret token prefixes (`sk-`, `ghp_`, `github_pat_`, `AKIA`, `AIza`, `xoxb-`) -> `<REDACTED_SECRET>`

## Optional Read-Only MCP Tool

When `mcp==2.3.0` is installed, `server.py` exposes `aar2uts_harmony_audit(archive_path, plugin_dir=None, native_src=None, fail_on="high")` with `read_only_hint=True`, `open_world_hint=False`. It never writes files and mirrors `python -B -m aar2uts harmony-audit --format json`.

## Offline Synthetic Demo

Run the self-contained synthetic demo (zero pip deps, zero network, zero host path leaks):

```sh
python -B examples/run_harmony_demo.py
```

Verbatim redacted transcript: [docs/assets/harmony-audit-transcript.txt](assets/harmony-audit-transcript.txt).

## Honest Scope Boundaries

- Static audit and scaffold draft generation only; does **not** compile ArkTS/UTS, build CMake/NDK `libace_napi.z.so` libraries, invoke DevEco Studio or HBuilderX, or run on a HarmonyOS NEXT device.
- Generated files under `harmony-scaffold/` must be reviewed, completed, compiled in **DevEco Studio + HBuilderX**, and verified on a **physical HarmonyOS NEXT device**.
