# Changelog

Dates are recorded in UTC.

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
