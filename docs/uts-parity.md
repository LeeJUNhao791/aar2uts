# `aar2uts uts-parity` — Dual-Platform `uni-app x` UTS Parity Gate (Android ↔ HarmonyOS NEXT)

```sh
python -m aar2uts uts-parity <plugin-dir> \
  [--format text|json|markdown|html] \
  [--json] \
  [--out <new-dir>] \
  [--require-harmony]
```

`uts-parity` is a deterministic, 100% offline **Python 3.11+ standard-library** gate for `uni-app x` dual-platform native UTS plugins across **Android (`utssdk/app-android/`)** and **HarmonyOS NEXT (`utssdk/app-harmony/`)**. It inspects `<plugin-dir>` strictly read-only, refuses symlinks, auto-redacts host user paths (`<USER_HOME>`) and secret prefixes (`<REDACTED_SECRET>`), and refuses to overwrite existing `--out` targets.

## Strict 3-State Exit Contract

| Exit code | Status | Output stream | Meaning |
| --- | --- | --- | --- |
| `0` | `pass` | stdout (`text`, `json`, `markdown`, or `html`) | Zero `UP1xx`–`UP3xx` parity or compliance issues detected. |
| `1` | `fail` | stdout (`text`, `json`, `markdown`, or `html`) | One or more blocking `UP101`–`UP302` dual-platform parity or native ABI issues detected. |
| `2` | `unable` / `error` | stderr JSON | Invalid CLI arguments, missing/invalid plugin directory, symlink refusal, corrupt `.aar`/`.har`/JSON5, or existing `--out` directory (`E_OUTPUT_EXISTS`). |

## Rule Families (`UP1xx` – `UP3xx`)

### `UP1xx` — `interface.uts` ↔ `app-android/index.uts` & `app-harmony/index.uts` Export & Contract Parity

- **`UP101` (`high`)**: Exported functions, types, enums, or error-code constants (`ERR_*`, `*ErrorCode`) declared in `utssdk/interface.uts` are missing from `app-android/index.uts` or `app-harmony/index.uts` (or exported on only one platform). With `--require-harmony`, a missing `app-harmony/index.uts` also fails with `UP101`.
- **`UP102` (`high`)**: Exported function contract drift between Android and HarmonyOS (or against `interface.uts`), including `async`/`Promise` vs synchronous return mismatch, required parameter arity mismatch, or asymmetric `UniError` / `ERR_*` error-code handling.

### `UP2xx` — Permission & Manifest Symmetry (`AndroidManifest.xml` / `config.json` ↔ `module.json5`)

- **`UP201` (`high`)**: Sensitive Android permissions declared in `app-android/AndroidManifest.xml` or `app-android/config.json` — covering Bluetooth (`BLUETOOTH_SCAN`/`BLUETOOTH_CONNECT`), Camera (`CAMERA`), Location (`ACCESS_FINE_LOCATION`/`ACCESS_COARSE_LOCATION`), Microphone (`RECORD_AUDIO`), Storage/Media, Contacts, Calendar, Sensors/Health, and Biometrics — lack a mapped HarmonyOS `ohos.permission.*` declaration in `app-harmony/module.json5` (`requestPermissions`), or vice versa.
- **`UP202` (`high`)**: HarmonyOS `module.json5` `requestPermissions` entries for `user_grant` sensitive permissions are missing AppGallery store-mandatory `reason` (`$string:...`) or `usedScene` (`{"abilities": [...], "when": "inuse"|"always"}`) metadata. Pure-stdlib JSON5 parsing supports comments, trailing commas, single-quoted strings, and unquoted keys.

### `UP3xx` — Dual-Platform Native Binary ABI & Android 16 KB Linkage

- **`UP301` (`high`)**: Reuses `aar2uts/elf_check.py` to audit every `app-android/libs/*.aar` and `app-android/libs/**/*.so`, flagging any 64-bit (`arm64-v8a` / `x86_64`) ELF binary with `PT_LOAD p_align < 16384` (4 KB aligned) or non-congruent segments, as well as invalid ELF binaries.
- **`UP302` (`high`)**: Inspects HarmonyOS `app-harmony/libs/*.har` (both standard OHPM `.tar.gz`/`.tar` and `.zip` formats, with tar-slip/zip-slip and symlink refusal) plus unpacked `app-harmony/libs/**/*.so`. Verifies `arm64-v8a` presence when HarmonyOS native libs exist or when Android ships `arm64-v8a` `.so` libraries, and flags unsupported or bloated legacy ABIs (`armeabi`, `armeabi-v7a`, `x86`, `x86_64`) or ELF ABI mismatches.

## Create-Only Report Bundle (`--out <new-dir>`)

When `--out <new-dir>` is provided (refusing any existing directory or path inside `<plugin-dir>` with exit `2`), `uts-parity` writes three auto-redacted reports:

- `uts-parity-report.json` — Full structured parity JSON (`contract_parity`, `permission_symmetry`, `native_abi_audit`, `findings`, `provenance`).
- `uts-parity-report.md` — PR-ready Markdown parity report and permission symmetry matrix.
- `uts-parity-report.html` — Zero-script, CSP-hardened (`script-src 'none'`), HTML-escaped static report.

## Synthetic Fixtures & Offline Demo

Run the reproducible offline demo against the bundled purely synthetic fixtures ([`examples/uts-dual-drift/`](../examples/uts-dual-drift/) and [`examples/uts-dual-clean/`](../examples/uts-dual-clean/)):

```sh
python -B examples/run_uts_parity_demo.py
```

Verbatim redacted transcript: [docs/assets/uts-parity-transcript.txt](assets/uts-parity-transcript.txt).

## Honest Scope Boundaries

- Purely static offline analysis using Python 3.11+ standard library only.
- Does **not** compile UTS/ArkTS/Kotlin code, run HBuilderX or DevEco Studio builds, link NAPI C++ libraries, verify final APK/HAP signing, or execute on physical Android or HarmonyOS NEXT devices.
