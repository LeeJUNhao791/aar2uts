# aar2uts

[English](README.md) · [简体中文](README.zh-CN.md)

[![CI](https://github.com/LeeJUNhao791/aar2uts/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LeeJUNhao791/aar2uts/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/LeeJUNhao791/aar2uts?include_prereleases)](https://github.com/LeeJUNhao791/aar2uts/releases)
[![MIT License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Inspect Android `.aar` / `.jar` archives for manifest components, JVM public classes and callback interfaces, and 16 KB ELF `PT_LOAD` page alignment — and scaffold a uni-app UTS Android plugin using only Python 3.11+ standard library modules.

![aar2uts static inspection and uni-app UTS scaffold generation pipeline](docs/assets/aar2uts-demo.svg)

> **Static inspection & starting scaffold only**: Core `aar2uts` needs zero third-party packages and zero JDK. Generated UTS scaffolds embed `@UTSJS.keepAlive` and an `activeSubscriptionId` staleness guard, and must still be compiled in an HBuilderX custom Android debug base and verified on a physical device. All bundled test fixtures are synthetic.

## Quick start

Requires **Python 3.11+**. Core commands run offline with zero pip dependencies from the repository root:

```sh
# Inspect an .aar or .jar (prints structured JSON report)
python -m aar2uts inspect path/to/vendor-sdk.aar

# Generate a new uni-app UTS plugin scaffold (refuses to overwrite existing --out)
python -m aar2uts generate path/to/vendor-sdk.aar --out path/to/new-uts-plugin --plugin-id vendor-sdk

# Run the full synthetic unit test suite
python -B -m unittest discover -s tests -v
```

The pure-Python `.class` parser runs first. If it cannot parse a class, the tool automatically tries JDK `javap` when available on `PATH`; otherwise it records a skipped-class warning. Optional `--javap` additionally requests javap inspection of successfully parsed classes. Review warnings and `parser_engine` fields; inspection coverage can differ between environments.

## What `aar2uts` checks

1. **Archive & ZIP safety (`aar2uts/parser.py`)**:
   - Validates ZIP structure and CRCs, rejects zip-slip / unsafe entry paths and oversized archives, requires `AndroidManifest.xml` for `.aar` inputs, and records the input byte snapshot SHA-256.
2. **Manifest inspection (`aar2uts/manifest.py`)**:
   - Parses text `AndroidManifest.xml` and compiled binary AXML (with graceful string-pool fallback) to extract `package`, `minSdkVersion`, `targetSdkVersion`, `<uses-permission>` / `<uses-permission-sdk-23>`, `<service>`, and `<receiver>` components.
3. **Pure-Python `.class` bytecode & callback detection (`aar2uts/classfile.py`)**:
   - Reads `0xCAFEBABE` class headers, constant pool (`Utf8`, `Class`, `NameAndType`, `Long`/`Double` 2-slot entries, `MethodHandle`, `InvokeDynamic`, `Module`), `MethodParameters` when compiled with `-parameters`, access flags, public constructors/methods, and callback/listener interfaces (`Listener`, `Callback`, `Observer`, `Handler`, `Delegate`, etc.).
   - Maps JVM descriptors to TypeScript/UTS types (`string`, `number`, `boolean`, `void`, `Array<T>`, `any`).
4. **16 KB ELF `PT_LOAD` page-alignment check (`aar2uts/elf_check.py`)**:
   - Inspects every `jni/<abi>/*.so` ELF32/ELF64 program header table and checks `PT_LOAD` `p_align >= 16384`.
   - Flags any 64-bit ELF (`arm64-v8a`, `x86_64`, `riscv64`) with `p_align < 16384` (or invalid ELF bytes) as failing (`exit 1`).
   - Honestly reports `elf64_count == 0` (including pure-Java AARs or 32-bit-only AARs) as `native_libs.status = "no_64bit_native_libs"` rather than falsely claiming 16 KB verification.

## Exit codes & JSON contract

| Exit code | Output stream | Meaning |
| --- | --- | --- |
| `0` | stdout JSON | `inspect` passed (`pass` or `no_64bit_native_libs`), or `generate` created the new scaffold |
| `1` | stdout JSON | `inspect` detected 16 KB alignment failure (`p_align < 16384`) or invalid ELF under `jni/` |
| `2` | stderr JSON | Invalid CLI arguments, missing/corrupt input, missing `.aar` manifest, or existing `--out` path |

Stable error codes: `E_ARGUMENT`, `E_NOT_FOUND`, `E_ARCHIVE`, `E_OUTPUT_EXISTS`, `E_OUTPUT_PARENT`, `E_IO`, `E_PARSE`. See [the full design contract](docs/design/contract.md).

`generate` can return `0` and create a scaffold even when native alignment inspection fails. Check its `native_libs` and `warnings` fields; scaffold creation does not mean the SDK passed inspection. Use `inspect` separately when gating on alignment.

## Generated UTS scaffold layout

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

For detected callback/listener interfaces and registration methods, `utssdk/app-android/index.uts` embeds:

- `@UTSJS.keepAlive` on callback-registering functions so long-lived native listeners remain callable across asynchronous events.
- An `activeSubscriptionId` staleness guard (`const subscriptionId = ++activeSubscriptionId` and `if (subscriptionId !== activeSubscriptionId) return`) plus increments on `stop*` / `invalidateSubscriptionGuard()`, discarding delayed native worker callbacks that arrive after a page stops listening or unloads (inspired by [uniapp-uts-sdk-starter](https://github.com/LeeJUNhao791/uniapp-uts-sdk-starter)).

## Optional read-only MCP adapter

The core CLI requires no third-party packages. If you want an optional local MCP stdio tool for coding agents:

```sh
pip install -r requirements-mcp.txt
python server.py
```

`server.py` uses a conditional `mcp==2.3.0` import and exposes one read-only tool, `aar2uts_inspect(archive_path)` (`read_only_hint=True`, `open_world_hint=False`), returning `{exit_code, report}` from `python -B -m aar2uts inspect`. See [SKILL.md](SKILL.md) for agent integration guidance.

## Scope & honest limits

- **Static analysis only**: `aar2uts` does not execute Android Gradle builds, merge resources/R8 consumer rules, load `.so` files via JNI, or run an Android emulator/device.
- **Type inference limits**: JVM bytecode without `-parameters` omits parameter names (defaulting to `arg0`, `arg1`, ...); non-primitive external Java parameters/returns map to `any` in `interface.uts` for manual refinement.
- **No overwrite guarantee**: `generate` refuses existing `--out` targets so existing plugin edits are never overwritten.
- **Required downstream check**: Compile the generated `uni_modules` plugin inside HBuilderX as a custom Android debug base and verify permissions, ProGuard/R8 rules, and callback lifecycle on a physical device.

## Contributing & license

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md). Released under the [MIT License](LICENSE).
