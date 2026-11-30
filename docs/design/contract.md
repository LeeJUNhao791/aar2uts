# `aar2uts` Design Contract

Status: `v0.1.0-preview.1` offline static inspection and UTS scaffold baseline.

## 1. Scope & Guarantees

`aar2uts` performs deterministic, offline static analysis of Android `.aar` and `.jar` archives using Python 3.11+ standard library modules only:

1. Archive & ZIP safety validation (`AndroidManifest.xml` required for `.aar`, optional for `.jar`).
2. `AndroidManifest.xml` extraction (`package`, `minSdkVersion`, `targetSdkVersion`, `<uses-permission>`, `<uses-permission-sdk-23>`, `<service>`, `<receiver>`), supporting text XML and binary AXML with graceful string-pool fallback.
3. JVM `.class` bytecode parsing (`0xCAFEBABE`, constant pool UTF8/Class/NameAndType/Long/Double/MethodHandle/InvokeDynamic, public classes, interfaces, constructors, methods, `MethodParameters` when present, and callback/listener detection), plus optional `javap` fallback when JDK `javap` is installed on `PATH`.
4. ELF32/ELF64 `PT_LOAD` `p_align` checking across `jni/<abi>/*.so` for Android 16 KB page alignment (`p_align >= 16384`).
5. Create-only uni-app UTS Android plugin scaffold generation (`package.json`, `utssdk/interface.uts`, `utssdk/app-android/index.uts`, `utssdk/app-android/config.json`, `utssdk/app-android/libs/<archive>`, `README-generated.md`), embedding `@UTSJS.keepAlive` and `activeSubscriptionId` staleness guard skeletons.

`aar2uts` does **not** run Gradle, R8/ProGuard, Android runtime JNI loading, HBuilderX compilation, or physical device tests. Generated UTS scaffolds are unverified starting templates.

## 2. Bounded Input Limits

| Resource | Limit | On violation |
| --- | --- | --- |
| Input archive size | 256 MiB (`268,435,456` bytes) | Exit `2`, `E_ARCHIVE` |
| Single ZIP entry uncompressed size | 64 MiB (`67,108,864` bytes) | Exit `2`, `E_ARCHIVE` |
| Total uncompressed ZIP size | 512 MiB (`536,870,912` bytes) | Exit `2`, `E_ARCHIVE` |
| Single `.so` read size | 128 MiB (`134,217,728` bytes) | Flagged `invalid_elf`, Exit `1` |
| Total scanned `.class` entries | 20,000 | Exit `2`, `E_ARCHIVE` |
| ZIP entry path safety | Relative POSIX paths only (no `\`, leading `/`, `:`, or `..`) | Exit `2`, `E_ARCHIVE` |

## 3. CLI Contract & Exit Codes

### Commands

```sh
python -m aar2uts inspect <aar_or_jar> [--javap]
python -m aar2uts generate <aar_or_jar> --out <new_dir> [--plugin-id <id>] [--javap]
```

### Exit Codes

| Code | Stream | Meaning |
| --- | --- | --- |
| `0` | stdout JSON | `inspect` passed (or `elf64_count == 0`, reported as `native_libs.status = "no_64bit_native_libs"`), or `generate` succeeded |
| `1` | stdout JSON | `inspect` found one or more ELF64 `jni/<abi>/*.so` entries with `PT_LOAD p_align < 16384` (or invalid ELF in `jni/`) |
| `2` | stderr JSON | Invalid arguments, missing/unreadable input, corrupt ZIP, missing `AndroidManifest.xml` in `.aar`, unsafe ZIP path, or `--out` already exists |

### Stable Error Codes (`status = "error"`)

- `E_ARGUMENT`: Invalid CLI syntax, unknown subcommand/flag, or invalid `--plugin-id` (must match `^[a-z0-9][a-z0-9_-]{0,63}$`).
- `E_NOT_FOUND`: Input archive path does not exist or is not a file.
- `E_ARCHIVE`: Non-`.aar`/`.jar` extension, corrupt ZIP/CRC, missing `AndroidManifest.xml` in `.aar`, unsafe path traversal, or archive limit exceeded.
- `E_OUTPUT_EXISTS`: Target `--out` path already exists (including an empty directory or symlink).
- `E_OUTPUT_PARENT`: Parent directory of `--out` does not exist or is not a directory.
- `E_IO`: Filesystem read or write error.
- `E_PARSE`: Fatal parse error.

## 4. 16 KB ELF Page Alignment Policy

- For every `jni/<abi>/*.so` entry:
  - Parse ELF header (`\x7fELF`, `EI_CLASS` 1=ELF32 / 2=ELF64, `EI_DATA` 1=LE / 2=BE).
  - Inspect every `PT_LOAD` (`p_type == 1`) program header entry.
  - `aligned_16k = (pt_load_count > 0) and (min_p_align >= 16384)`.
- Archive summary:
  - If `invalid_elf_count > 0` or any ELF64 `.so` has `aligned_16k == False`: `native_libs.status = "fail"`, top-level `status = "fail"`, CLI `inspect` exits `1`.
  - Else if `elf64_count == 0`: `native_libs.status = "no_64bit_native_libs"` (honest reporting when an AAR has zero `.so` files or only 32-bit ELF32 `.so` files), top-level `status = "pass"`, CLI `inspect` exits `0`.
  - Else: `native_libs.status = "pass"`, top-level `status = "pass"`, CLI `inspect` exits `0`.

## 5. JVM Descriptor -> UTS Type Mapping

| JVM Descriptor | Java Type | UTS Type (`interface.uts` / exported API) |
| --- | --- | --- |
| `V`, `Ljava/lang/Void;` | `void` | `void` |
| `Z`, `Ljava/lang/Boolean;` | `boolean` | `boolean` |
| `B`, `S`, `I`, `J`, `F`, `D`, `Ljava/lang/Byte;`..`Double;`, `Ljava/lang/Number;` | numeric primitives / boxed | `number` |
| `C`, `Ljava/lang/Character;`, `Ljava/lang/String;`, `Ljava/lang/CharSequence;` | `char` / `String` | `string` |
| `[T` | `T[]` | `Array<mapped(T)>` |
| `Ljava/util/List;`, `ArrayList`, `Collection`, `Set`, `HashSet` | collections | `Array<any>` |
| Detected callback/listener interface param in registration method | SDK interface | `<Interface>Callback` / `<Interface>Callbacks` |
| Other `Lpkg/Type;` | object reference | `any` (with Java type retained in `inspect` JSON) |

## 6. Optional Read-Only MCP Adapter

`server.py` uses a conditional import for `mcp` (`mcp==2.3.0` in `requirements-mcp.txt`). When installed, it exposes one tool:

- `aar2uts_inspect(archive_path: str)` with `ToolAnnotations(read_only_hint=True, open_world_hint=False)`
- Invokes `python -B -m aar2uts inspect -- <archive_path>` without modifying working directory and returns `{exit_code, report}`.
