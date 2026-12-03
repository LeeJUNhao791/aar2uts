# `aar2uts` Design Contract

Status: `v0.2.0-preview.1` offline static inspection, UTS scaffold, and 4-dimensional SDK upgrade audit contract.

## 1. Scope & Guarantees

`aar2uts` performs deterministic, offline static analysis of Android `.aar` and `.jar` archives using Python 3.11+ standard library modules only:

1. Archive & ZIP safety validation (`AndroidManifest.xml` required for `.aar`, optional for `.jar`).
2. `AndroidManifest.xml` extraction (`package`, `minSdkVersion`, `targetSdkVersion`, `<uses-permission>`, `<uses-permission-sdk-23>`, `<activity>`, `<activity-alias>`, `<service>`, `<receiver>`, `<provider>`), supporting text XML and binary AXML with resource-map and string-pool fallback.
3. JVM `.class` bytecode parsing (`0xCAFEBABE`, constant pool, public & protected classes/fields/methods, `MethodParameters` when present, and callback/listener detection), plus optional `javap` fallback when JDK `javap` is installed on `PATH`.
4. ELF32/ELF64 `PT_LOAD` `p_align` and congruence checking across `jni/<abi>/*.so` (plus `lib/<abi>/*.so` in `upgrade`), plus `.dynsym`/`.dynstr` exported `JNI_OnLoad` / `Java_*` symbol parsing.
5. Create-only uni-app UTS Android plugin scaffold generation (`generate`) and 4-dimensional SDK upgrade auditing (`upgrade`) emitting `report.json`, `report.md`, zero-script CSP-hardened `report.html`, read-only `uts-migration.patch` + `uts-migration-notes.md`, and a `droid-chaos` Scenario v1 template draft (`chaos-regression.json`).

`aar2uts` does **not** run Gradle, R8/ProGuard, Android runtime JNI loading (`RegisterNatives`), HBuilderX compilation, or physical device tests. Generated UTS scaffolds, migration patches, and chaos drafts are review-only starting templates.

## 2. Bounded Input Limits

| Resource | Limit | On violation |
| --- | --- | --- |
| Input archive size | 256 MiB (`268,435,456` bytes) | Exit `2`, `E_ARCHIVE` |
| Single ZIP entry uncompressed size | 64 MiB (`67,108,864` bytes) | Exit `2`, `E_ARCHIVE` |
| Total uncompressed ZIP size | 512 MiB (`536,870,912` bytes) | Exit `2`, `E_ARCHIVE` |
| Single `.so` read size | 128 MiB (`134,217,728` bytes) | Flagged `invalid_elf`, Exit `1` |
| Total scanned `.class` entries | 20,000 | Exit `2`, `E_ARCHIVE` |
| Plugin text files (`--plugin-dir`) | 4 MiB (`4,194,304` bytes) | Exit `2`, `E_IO` |
| ZIP entry path safety | Relative POSIX paths only (no `\`, leading `/`, `:`, or `..`) | Exit `2`, `E_ARCHIVE` |

## 3. CLI Contract & Exit Codes

### Commands

```sh
python -m aar2uts inspect <aar_or_jar> [--javap]
python -m aar2uts generate <aar_or_jar> --out <new_dir> [--plugin-id <id>] [--javap]
python -m aar2uts upgrade <old_archive> <new_archive> --out <new_dir> [--plugin-dir <existing_uts_plugin>] [--allow-permission-additions] [--javap]
```

### Exit Codes

| Code | Stream | Meaning |
| --- | --- | --- |
| `0` | stdout JSON | `inspect` passed (`pass` or `no_64bit_native_libs`), `generate` succeeded, or `upgrade` found no breaking changes, 16 KB regressions, or disallowed manifest additions |
| `1` | stdout JSON | `inspect` detected ELF64 `p_align < 16384` (or invalid ELF), or `upgrade` detected breaking JVM/JNI changes, 16 KB alignment failure/regression, or disallowed manifest additions/exported components/`minSdkVersion` increases |
| `2` | stderr JSON | Invalid arguments, missing/unreadable input, missing `--plugin-dir`/`utssdk/interface.uts`, corrupt ZIP, missing `AndroidManifest.xml` in `.aar`, unsafe ZIP path, or `--out` already exists |

### Stable Error Codes (`status = "error"`)

- `E_ARGUMENT`: Invalid CLI syntax, unknown subcommand/flag, NUL byte in path, or invalid `--plugin-id` (`^[a-z0-9][a-z0-9_-]{0,63}$`).
- `E_NOT_FOUND`: Input archive or `--plugin-dir` (or its `utssdk/interface.uts`) does not exist.
- `E_ARCHIVE`: Non-`.aar`/`.jar` extension, corrupt ZIP/CRC, missing `AndroidManifest.xml` in `.aar`, unsafe path traversal, or archive limit exceeded.
- `E_OUTPUT_EXISTS`: Target `--out` path already exists (including an empty directory or symlink).
- `E_OUTPUT_PARENT`: Parent directory of `--out` does not exist or is not a directory.
- `E_IO`: Filesystem read or write error.
- `E_PARSE`: Fatal parse error.

## 4. `upgrade` 4-Dimensional Compatibility Rules

1. **`page_size_16kb`**:
   - Evaluates ELF64 `.so` segments for `PT_LOAD p_align >= 16384`, power-of-two `p_align`, and `(p_offset - p_vaddr) % p_align == 0`.
   - `elf64_count == 0` in both archives reports `status = "no_64bit_native_libs"` (never claiming 16 KB verification).
   - Breaking (`exit 1`): `PAGE_SIZE_16KB_REGRESSION` (`aligned -> unaligned`), `NEW_UNALIGNED_64BIT_SO`, `INVALID_ELF`.
   - Warning (`exit 0` if alone): `PREEXISTING_UNALIGNED_64BIT_SO` (`unaligned -> unaligned`).
2. **`native_jni`**:
   - Breaking (`exit 1`): `REMOVED_ABI`, `REMOVED_NATIVE_LIBRARY`, `REMOVED_JNI_SYMBOL` (`JNI_OnLoad`, `Java_*`), `ABI_MISMATCH`.
   - Warning (`exit 0` if alone): `REMOVED_EXPORTED_SYMBOL` (non-JNI `STT_FUNC`).
   - `status = "not_applicable"` when neither archive has native `.so` entries.
3. **`jvm_api`**:
   - Audits public classes and `public`/`protected` methods, constructors, and fields.
   - Breaking (`exit 1`): `REMOVED_PUBLIC_CLASS`, `CLASS_KIND_CHANGED`, `CLASS_MADE_FINAL`, `CLASS_MADE_ABSTRACT`, `SUPERCLASS_CHANGED`, `REMOVED_INTERFACE`, `REMOVED_PUBLIC_METHOD`, `METHOD_SIGNATURE_CHANGED`, `METHOD_VISIBILITY_NARROWED`, `METHOD_STATIC_CHANGED`, `METHOD_MADE_FINAL`, `METHOD_MADE_ABSTRACT`, `INTERFACE_ABSTRACT_METHOD_ADDED`, `REMOVED_PUBLIC_FIELD`, `FIELD_TYPE_CHANGED`, `FIELD_VISIBILITY_NARROWED`, `FIELD_STATIC_CHANGED`, `FIELD_MADE_FINAL`.
4. **`manifest`**:
   - Breaking (`exit 1`): `ADDED_PERMISSION` (unless `--allow-permission-additions`), `ADDED_EXPORTED_COMPONENT` (`android:exported="true"` newly introduced or flipped across `activity`/`activity-alias`/`service`/`receiver`/`provider`), `MIN_SDK_INCREASED`.
   - Warning (`exit 0` if alone): `ADDED_PERMISSION_ALLOWED`, `MIN_SDK_ADDED`, `MIN_SDK_DECREASED`, `TARGET_SDK_SHIFTED`.

## 5. Read-Only UTS Migration Preview & Chaos Draft

- `--plugin-dir` is read strictly read-only and never modified.
- `uts-migration.patch` and `uts-migration-notes.md` are emitted solely under `--out <new_dir>`, preserving `@UTSJS.keepAlive` and `activeSubscriptionId` staleness guard skeletons.
- `chaos-regression.json` validates against `droid-chaos` Schema v1 (`validate_chaos_scenario_v1`) and uses non-fabricated placeholder fields (`package_name: "replace.with.app.package"`, `activity: ".REPLACE_WITH_LAUNCHER_ACTIVITY"`) alongside explicit `<REPLACE_WITH_APP_PACKAGE>` / `<REPLACE_WITH_LAUNCHER_ACTIVITY>` markers in descriptions and `logcat_wait.pattern`.

## 6. Optional Read-Only MCP Adapter

`server.py` uses a conditional import for `mcp` (`mcp==2.3.0` in `requirements-mcp.txt`). When installed, it exposes two strictly read-only tools (`read_only_hint=True`, `open_world_hint=False`):

- `aar2uts_inspect(archive_path: str)` — invokes `python -B -m aar2uts inspect -- <archive_path>` and returns `{exit_code, report}`.
- `aar2uts_upgrade_audit(old_archive: str, new_archive: str, allow_permission_additions: bool = False)` — invokes read-only `aar2uts._upgrade_readonly` in memory (writes zero files) and returns `{exit_code, report}`.
