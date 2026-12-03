---
name: aar2uts
description: Inspect an Android .aar or .jar archive, scaffold a uni-app UTS Android plugin with @UTSJS.keepAlive and subscription-ID staleness guards, or run a 4-dimensional SDK upgrade audit (16 KB ELF64, JNI symbols, JVM API, Manifest) emitting a read-only UTS patch preview and droid-chaos Scenario v1 draft.
license: MIT
---

# aar2uts

Use this tool when auditing an Android `.aar`/`.jar` SDK before integrating it into a uni-app UTS Android plugin, generating an initial `uni_modules` UTS scaffold, or auditing an SDK version upgrade (`old_archive -> new_archive`).

## CLI Usage

Run from the repository root with Python 3.11+ (standard library only):

```sh
python -m aar2uts inspect path/to/sdk.aar
python -m aar2uts generate path/to/sdk.aar --out path/to/new-uts-plugin --plugin-id vendor-sdk
python -m aar2uts upgrade path/to/old-sdk.aar path/to/new-sdk.aar --out path/to/upgrade-report [--plugin-dir path/to/existing-uts-plugin] [--allow-permission-additions]
```

### Exit Codes

- `0`: `inspect` passed (or found 0 64-bit `.so` files, reported as `no_64bit_native_libs`), `generate` created the new scaffold, or `upgrade` found no breaking changes, 16 KB regressions, or disallowed manifest additions.
- `1`: `inspect` found one or more 64-bit native `.so` libraries under `jni/<abi>/` failing `PT_LOAD` `p_align >= 16384` (or invalid ELF data), or `upgrade` detected breaking JVM/JNI changes, 16 KB alignment failure/regression, or disallowed manifest permission/exported-component/minSdk changes.
- `2`: Invalid CLI arguments, missing/corrupt archive, unsafe ZIP entry path, missing `--plugin-dir` / `utssdk/interface.uts`, or `--out` already exists (`E_OUTPUT_EXISTS`).

### `upgrade` Output Bundle (`--out <new_dir>`)

- `report.json` / `report.md` / zero-script `report.html`: 4-dimensional compatibility audit (`page_size_16kb`, `native_jni`, `jvm_api`, `manifest`).
- `uts-migration.patch` / `uts-migration-notes.md`: Strictly **read-only** unified diff preview preserving `@UTSJS.keepAlive` and `activeSubscriptionId` staleness guards (`--plugin-dir` is never modified in place).
- `chaos-regression.json`: Valid `droid-chaos` Scenario v1 draft tailored to manifest/callback deltas with explicit `<REPLACE_WITH_APP_PACKAGE>` and `<REPLACE_WITH_LAUNCHER_ACTIVITY>` template placeholders.

## Optional Read-Only MCP Tools

If `mcp==2.3.0` (`requirements-mcp.txt`) is installed, `server.py` exposes two strictly read-only local stdio tools (`read_only_hint=True`, `open_world_hint=False`):

- `aar2uts_inspect(archive_path)`: wraps `python -B -m aar2uts inspect` and returns `{exit_code, report}`.
- `aar2uts_upgrade_audit(old_archive, new_archive, allow_permission_additions=False)`: runs the 4-dimensional upgrade audit in memory (writes zero files) and returns `{exit_code, report}`.

## Verification & Scope Boundaries

- Inspection and upgrade audits are purely static (`AndroidManifest.xml`, JVM `.class` bytecode, ELF headers / `.dynsym` / `.dynstr`).
- `no_64bit_native_libs` means `elf64_count == 0`, not "16 KB verified".
- Generated UTS scaffolds and `uts-migration.patch` previews are review-only starting templates (`@UTSJS.keepAlive` + `activeSubscriptionId` guard); verify dependencies, permissions, Gradle merge, and real-device callbacks in an HBuilderX custom Android debug base.
- `chaos-regression.json` uses placeholder target app identifiers (`<REPLACE_WITH_APP_PACKAGE>`, `<REPLACE_WITH_LAUNCHER_ACTIVITY>`) and must be populated with real target app values before running `droid-chaos`.
