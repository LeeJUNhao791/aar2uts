---
name: aar2uts
description: Inspect an Android .aar or .jar archive for manifest permissions/components, JVM public classes and callback interfaces, and 16 KB ELF PT_LOAD alignment, or scaffold a uni-app UTS Android plugin with @UTSJS.keepAlive and subscription-ID staleness guards.
license: MIT
---

# aar2uts

Use this tool when auditing an Android `.aar`/`.jar` SDK before integrating it into a uni-app UTS Android plugin, or when generating an initial `uni_modules` UTS scaffold.

## CLI Usage

Run from the repository root with Python 3.11+ (standard library only):

```sh
python -m aar2uts inspect path/to/sdk.aar
python -m aar2uts generate path/to/sdk.aar --out path/to/new-uts-plugin --plugin-id vendor-sdk
```

### Exit Codes

- `0`: `inspect` passed (or found 0 64-bit `.so` files, reported as `no_64bit_native_libs`), or `generate` created the new scaffold.
- `1`: `inspect` found one or more 64-bit native `.so` libraries under `jni/<abi>/` failing `PT_LOAD` `p_align >= 16384` (or invalid ELF data).
- `2`: Invalid CLI arguments, missing/corrupt archive, unsafe ZIP entry path, or `--out` already exists.

## Optional Read-Only MCP Tool

If `mcp==2.3.0` (`requirements-mcp.txt`) is installed, `server.py` exposes one local read-only stdio tool:

- `aar2uts_inspect(archive_path)` (`read_only_hint=True`, `open_world_hint=False`): wraps `python -B -m aar2uts inspect` and returns `{exit_code, report}`.

## Verification & Scope Boundaries

- Inspection is purely static (`AndroidManifest.xml`, JVM `.class` bytecode, ELF `PT_LOAD` headers).
- `no_64bit_native_libs` means `elf64_count == 0`, not "16 KB verified".
- Generated UTS scaffolds are starting templates (`@UTSJS.keepAlive` + `activeSubscriptionId` guard); verify dependencies, permissions, Gradle merge, and real-device callbacks in an HBuilderX custom Android debug base.
