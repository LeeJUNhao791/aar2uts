---
name: aar2uts
description: Inspect an Android .aar or .jar archive, scaffold a uni-app UTS Android plugin with @UTSJS.keepAlive and subscription-ID staleness guards, run a 4-dimensional SDK upgrade audit (16 KB ELF64, JNI symbols, JVM API, Manifest), run the HarmonyOS NEXT NAPI & UTS parity gate (HM1xx-HM3xx), gate dual-platform Android <-> HarmonyOS NEXT UTS plugin parity (UP1xx-UP3xx), or audit Android WebView, DeepLink, and uni-app H5<->UTS bridges (BR101-BR302).
license: MIT
---

# aar2uts

Use this tool when auditing an Android `.aar`/`.jar` SDK before integrating it into a uni-app UTS Android plugin, generating an initial `uni_modules` UTS scaffold, auditing an SDK version upgrade (`old_archive -> new_archive`), gating HarmonyOS NEXT ArkTS/UTS + Node-API migration parity (`harmony-audit`), gating dual-platform UTS parity (`uts-parity`), or running the offline bridge security & compliance gate (`bridge-audit`).

## CLI Usage

Run from the repository root with Python 3.11+ (standard library only):

```sh
python -m aar2uts inspect path/to/sdk.aar
python -m aar2uts generate path/to/sdk.aar --out path/to/new-uts-plugin --plugin-id vendor-sdk
python -m aar2uts upgrade path/to/old-sdk.aar path/to/new-sdk.aar --out path/to/upgrade-report [--plugin-dir path/to/existing-uts-plugin] [--allow-permission-additions]
python -m aar2uts audit-16k path/to/existing-uts-plugin --json
python -m aar2uts harmony-audit path/to/sdk.aar [--plugin-dir path/to/existing-uts-plugin] [--native-src path/to/jni-cpp] [--out path/to/new-harmony-out] [--format text|json] [--fail-on high|medium|low]
python -m aar2uts uts-parity path/to/existing-uts-plugin [--format text|json|markdown|html] [--json] [--out path/to/new-parity-out] [--require-harmony]
python -m aar2uts bridge-audit path/to/project-or-plugin [--format text|json|markdown|html] [--out path/to/new-bridge-out]
```

### Exit Codes

- `0`: `inspect` passed (or found 0 64-bit `.so` files, reported as `no_64bit_native_libs`), `generate` created the new scaffold, `upgrade` found no breaking changes, `audit-16k` passed, `harmony-audit` found zero blocking `HM1xx`/`HM2xx` findings at or above `--fail-on`, `uts-parity` found zero `UP1xx`–`UP3xx` parity/compliance issues, or `bridge-audit` found zero `BR101`–`BR302` bridge security findings.
- `1`: `inspect` found one or more 64-bit native `.so` libraries failing `PT_LOAD` `p_align >= 16384` (or invalid ELF data), `upgrade` detected breaking JVM/JNI/16 KB/manifest changes, `audit-16k` detected a failing ELF64 library, `harmony-audit` detected blocking `HM1xx`/`HM2xx` findings, `uts-parity` detected `UP101`–`UP302` dual-platform drift, or `bridge-audit` detected blocking `BR101`–`BR302` findings.
- `2`: Invalid CLI arguments, missing/corrupt archive, invalid ELF, unsafe ZIP/TAR entry path, symlink refusal, missing `--plugin-dir` or `--native-src`, or `--out` already exists (`E_OUTPUT_EXISTS`).

### `bridge-audit` Output Bundle (`--out <new_dir>`)

- `report.json` / `report.md` / zero-script CSP `report.html` (`script-src 'none'`, inline pure-SVG Bridge Attack Surface card) / `bridge-audit.svg`: Auto-redacted (`<USER_HOME>`, `<REDACTED_SECRET>`) static security audit covering `BR101` (WebView/SSL), `BR102` (`@JavascriptInterface` source + `.aar`/`.jar` bytecode), `BR201` (Intent redirection), `BR202` (DeepLink/exported component hijacking), `BR301` (`uni-app` H5↔UTS sensitive data/path traversal/reflection), and `BR302` (over-broad permissions/cleartext traffic).

### `harmony-audit` Output Bundle (`--out <new_dir>`)

- `report.json` / `report.md` / zero-script CSP `report.html` (`script-src 'none'`): Auto-redacted (`<USER_HOME>`, `<REDACTED_SECRET>`) audit report with `HM101`–`HM103` ArkTS findings, `HM201`–`HM203` JNI→NAPI findings, and deterministic 1-to-1 JNI → Node-API symbol mapping.
- `harmony-scaffold/utssdk/app-harmony/index.uts` (`HM301`): Typed ArkTS/UTS parity draft with `common.UIAbilityContext`, `activeSubscriptionId` staleness guard, and `dispose()` teardown.
- `harmony-scaffold/utssdk/app-harmony/napi_bridge_stub.cpp` (`HM302`, emitted when JNI symbols or `--native-src` exist): Node-API C++ stub skeleton showing `napi_module_register`, `napi_define_properties`, and `napi_create_threadsafe_function` / `napi_release_threadsafe_function`.
- `harmony-scaffold/README-harmony-migration.md` (`HM303`): Honest boundary checklist for DevEco Studio + HBuilderX + physical HarmonyOS NEXT device validation.

### `upgrade` Output Bundle (`--out <new_dir>`)

- `report.json` / `report.md` / zero-script `report.html`: 4-dimensional compatibility audit (`page_size_16kb`, `native_jni`, `jvm_api`, `manifest`).
- `uts-migration.patch` / `uts-migration-notes.md`: Strictly **read-only** unified diff preview preserving `@UTSJS.keepAlive` and `activeSubscriptionId` staleness guards (`--plugin-dir` is never modified in place).
- `chaos-regression.json`: Valid `droid-chaos` Scenario v1 draft tailored to manifest/callback deltas with explicit `<REPLACE_WITH_APP_PACKAGE>` and `<REPLACE_WITH_LAUNCHER_ACTIVITY>` template placeholders.

## Optional Read-Only MCP Tools

If `mcp==2.3.0` (`requirements-mcp.txt`) is installed, `server.py` exposes three strictly read-only local stdio tools (`read_only_hint=True`, `open_world_hint=False`):

- `aar2uts_inspect(archive_path)`: wraps `python -B -m aar2uts inspect` and returns `{exit_code, report}`.
- `aar2uts_upgrade_audit(old_archive, new_archive, allow_permission_additions=False)`: runs the 4-dimensional upgrade audit in memory (writes zero files) and returns `{exit_code, report}`.
- `aar2uts_harmony_audit(archive_path, plugin_dir=None, native_src=None, fail_on="high")`: runs `harmony-audit --format json` in memory (writes zero files, auto-redacted) and returns `{exit_code, report}`.

## Verification & Scope Boundaries

- Inspection, upgrade audits, and HarmonyOS parity audits are purely static (`AndroidManifest.xml`, JVM `.class` bytecode, ELF headers / `.dynsym` / `.dynstr`, read-only `.uts`/`.ts`/C++ source scans).
- `no_64bit_native_libs` / `no_native_jni_surface` means `elf64_count == 0`, not "16 KB or HarmonyOS runtime verified".
- Generated Android UTS scaffolds, `uts-migration.patch` previews, and `harmony-scaffold/` drafts are review-only starting templates; verify compilation and real-device behavior in HBuilderX, DevEco Studio, and physical Android / HarmonyOS NEXT devices.
- `chaos-regression.json` uses placeholder target app identifiers (`<REPLACE_WITH_APP_PACKAGE>`, `<REPLACE_WITH_LAUNCHER_ACTIVITY>`) and must be populated with real target app values before running `droid-chaos`.
