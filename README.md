# aar2uts

[English](README.md) · [简体中文](README.zh-CN.md)

[![CI](https://github.com/LeeJUNhao791/aar2uts/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LeeJUNhao791/aar2uts/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/LeeJUNhao791/aar2uts?include_prereleases)](https://github.com/LeeJUNhao791/aar2uts/releases)
[![MIT License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Inspect Android `.aar` / `.jar` archives, scaffold uni-app UTS Android plugins, and run a 4-dimensional SDK upgrade audit (`aar2uts upgrade`) producing compatibility reports, a read-only UTS bridge patch preview, and a `droid-chaos` Scenario v1 draft — using only Python 3.11+ standard library modules.

Current source preview: **v0.3.0-preview.2**. See [CHANGELOG.md](CHANGELOG.md); `python -m aar2uts --version` reports the source version.

![aar2uts 15-second terminal demo showing inspect, generate, and 4-D upgrade audit](docs/assets/aar2uts-demo.gif)

![aar2uts static inspection, uni-app UTS scaffold generation, and 4-D upgrade audit pipeline](docs/assets/aar2uts-demo.svg)

> **Static inspection, scaffold & read-only upgrade previews only**: Core `aar2uts` needs zero third-party packages and zero JDK. Generated UTS scaffolds and `uts-migration.patch` previews embed `@UTSJS.keepAlive` and `activeSubscriptionId` staleness guards, and must still be compiled in an HBuilderX custom Android debug base and verified on a physical device. All bundled test fixtures are synthetic.

## Quick start

Requires **Python 3.11+**. Core commands run offline with zero pip dependencies from the repository root:

```sh
# 1. Inspect an .aar or .jar (prints structured JSON report)
python -m aar2uts inspect path/to/vendor-sdk.aar

# 2. Generate a new uni-app UTS plugin scaffold (refuses to overwrite existing --out)
python -m aar2uts generate path/to/vendor-sdk.aar --out path/to/new-uts-plugin --plugin-id vendor-sdk

# 3. Audit an SDK upgrade (old -> new) across 4 dimensions + UTS patch + droid-chaos draft
python -m aar2uts upgrade path/to/sdk-v1.aar path/to/sdk-v2.aar --out path/to/upgrade-audit \
  --plugin-dir path/to/existing-uts-plugin

# 4. Check the absolute current ELF64 state of local/explicitly resolved plugin AARs
python -m aar2uts audit-16k path/to/existing-uts-plugin --json

# Run the full synthetic unit test suite
python -B -m unittest discover -s tests -v
```

The pure-Python `.class` parser runs first. If it cannot parse a class, `inspect` / `generate` automatically tries JDK `javap` when available on `PATH`; otherwise it records a skipped-class warning. Optional `--javap` additionally requests javap inspection of successfully parsed classes. Review warnings and `parser_engine` fields; inspection coverage can differ between environments.

## What `aar2uts` checks

[`audit-16k`](docs/audit-16k.md) adds an absolute current-state plugin AAR check,
with archive/native hashes and optional Toolkit resolved dependency evidence.
Its exits are 0 (specified scope passed), 1 (known failure) and 2 (incomplete,
unsupported or no applicable ELF64 input). It does not change the relative
`upgrade` exits below or verify final APK packaging/runtime.

1. **Archive & ZIP safety (`aar2uts/parser.py`)**:
   - Validates ZIP structure and CRCs, rejects zip-slip / unsafe entry paths and oversized archives, requires `AndroidManifest.xml` for `.aar` inputs, and records input SHA-256 snapshots.
2. **Manifest inspection & delta (`aar2uts/manifest.py`)**:
   - Parses text `AndroidManifest.xml` and compiled binary AXML (including resource-map and string-pool fallback) to extract `package`, `minSdkVersion`, `targetSdkVersion`, `<uses-permission>` / `<uses-permission-sdk-23>`, and `<activity>` / `<activity-alias>` / `<service>` / `<receiver>` / `<provider>` components.
3. **Pure-Python `.class` bytecode & callback surface (`aar2uts/classfile.py`)**:
   - Reads `0xCAFEBABE` class headers, constant pool (`Utf8`, `Class`, `NameAndType`, `Long`/`Double` 2-slot entries, `MethodHandle`, `InvokeDynamic`, `Module`), `MethodParameters`, access flags, `public`/`protected` constructors, methods, fields, and callback/listener interfaces (`Listener`, `Callback`, `Observer`, `Handler`, `Delegate`, etc.).
   - Maps JVM descriptors to TypeScript/UTS types (`string`, `number`, `boolean`, `void`, `Array<T>`, `any`).
4. **16 KB ELF `PT_LOAD` & JNI `.dynsym` audit (`aar2uts/elf_check.py`)**:
   - Inspects every `jni/<abi>/*.so` (and `lib/<abi>/*.so` in `upgrade`) ELF32/ELF64 program header table for `PT_LOAD p_align >= 16384` and `(p_offset - p_vaddr) % p_align == 0`, and parses `.dynsym`/`.dynstr` for exported `JNI_OnLoad` / `Java_*` symbols.
   - Honestly reports `elf64_count == 0` (pure-Java AARs or 32-bit-only AARs) as `no_64bit_native_libs` rather than falsely claiming 16 KB verification.

## `aar2uts upgrade` workflow (`aar2uts/upgrade.py`)

```sh
python -m aar2uts upgrade <old_archive> <new_archive> --out <new_dir> [--plugin-dir <existing_uts_plugin>] [--allow-permission-additions]
```

`upgrade` checks four binary compatibility dimensions and writes six deterministic files into a brand-new `--out <new_dir>` (strictly refusing existing directories, even empty ones, with exit code `2` and `E_OUTPUT_EXISTS`):

| Output file | Purpose |
| --- | --- |
| `report.json` | Full structured 4-dimensional audit JSON (also printed to `stdout`) |
| `report.md` | PR-ready Markdown compatibility summary |
| `report.html` | Zero-script, CSP-hardened static HTML report |
| `uts-migration.patch` | **Read-only** unified diff preview preserving `@UTSJS.keepAlive` and `activeSubscriptionId` guards |
| `uts-migration-notes.md` | Migration checklist covering callbacks, methods, permissions, and `minSdkVersion` |
| `chaos-regression.json` | Valid `droid-chaos` Scenario v1 draft (`airgap_enable` -> `assert_airgap` -> `trim_memory` -> `process_kill` -> `logcat_wait`) |

- **Strictly read-only on `--plugin-dir`**: `aar2uts upgrade` inspects `<existing_uts_plugin>/utssdk/*` in read-only mode to preserve custom user types while generating `uts-migration.patch` and **never** modifies `<existing_uts_plugin>` in place.
- **No fabricated app IDs in `chaos-regression.json`**: Emits explicit `<REPLACE_WITH_APP_PACKAGE>` / `<REPLACE_WITH_LAUNCHER_ACTIVITY>` template markers (`package_name: "replace.with.app.package"`, `activity: ".REPLACE_WITH_LAUNCHER_ACTIVITY"`) requiring target app values before running `droid-chaos`.
- **`--allow-permission-additions`**: Downgrades newly added `<uses-permission>` entries from breaking (`exit 1`) to warnings (`exit 0` if no other breaking issues).

## Exit codes & JSON contract

| Exit code | Output stream | Meaning |
| --- | --- | --- |
| `0` | stdout JSON | `inspect` passed (`pass` or `no_64bit_native_libs`), `generate` created the new scaffold, or `upgrade` found no breaking changes, 16 KB regressions, or disallowed manifest additions |
| `1` | stdout JSON | `inspect` detected 16 KB ELF64 alignment failure/invalid ELF, or `upgrade` detected breaking JVM/JNI changes, 16 KB failure/regression, newly `exported="true"` components, `minSdkVersion` increase, or disallowed permission additions |
| `2` | stderr JSON | Invalid CLI arguments, missing/corrupt input, missing `--plugin-dir`/`utssdk/interface.uts`, missing `.aar` manifest, or existing `--out` path (`E_OUTPUT_EXISTS`) |

Stable error codes: `E_ARGUMENT`, `E_NOT_FOUND`, `E_ARCHIVE`, `E_OUTPUT_EXISTS`, `E_OUTPUT_PARENT`, `E_IO`, `E_PARSE`. See [the full design contract](docs/design/contract.md).

`generate` can return `0` and create a scaffold even when native alignment inspection fails. Check its `native_libs` and `warnings` fields; scaffold creation does not mean the SDK passed inspection. Use `inspect` or `upgrade` when gating on alignment or compatibility.

## Generated UTS scaffold layout (`generate`)

Optional [`--thread-safe-callbacks`](docs/thread-safe-callbacks.md) creates a
uni-app Vue 3 Android / HBuilderX 5.07 template for direct single-method void
interfaces with zero or String parameters. Delivery uses the platform main
dispatcher and rechecks the subscription inside each queued closure. Unsupported
signatures (including synchronous return values) exit 2 before output creation;
default generation is unchanged. This preview still requires SDK contract,
HBuilderX and device verification.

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

For detected callback/listener interfaces and registration methods, `utssdk/app-android/index.uts` embeds `@UTSJS.keepAlive` and an `activeSubscriptionId` staleness guard (`const subscriptionId = ++activeSubscriptionId` and `if (subscriptionId !== activeSubscriptionId) return`, inspired by [uniapp-uts-sdk-starter](https://github.com/LeeJUNhao791/uniapp-uts-sdk-starter)).

## Optional read-only MCP adapter

The core CLI requires no third-party packages. If you want optional local MCP stdio tools for coding agents:

```sh
pip install -r requirements-mcp.txt
python server.py
```

`server.py` uses a conditional `mcp==2.3.0` import and exposes two strictly read-only tools (`read_only_hint=True`, `open_world_hint=False`):

- `aar2uts_inspect(archive_path)` — returns `{exit_code, report}` from `python -B -m aar2uts inspect`.
- `aar2uts_upgrade_audit(old_archive, new_archive, allow_permission_additions=False)` — runs the 4-dimensional upgrade audit in memory (writes zero files) and returns `{exit_code, report}`.

See [SKILL.md](SKILL.md) for agent integration guidance.

## Scope & honest limits

- **Static analysis only**: `aar2uts` does not execute Android Gradle builds, merge resources/R8 consumer rules, load `.so` files via JNI (`RegisterNatives`), or run an Android emulator/device.
- **Type inference limits**: JVM bytecode without `-parameters` omits parameter names (defaulting to `arg0`, `arg1`, ...); non-primitive external Java parameters/returns map to `any` in `interface.uts` for manual refinement.
- **No overwrite guarantee**: `generate` and `upgrade` refuse existing `--out` targets, and `upgrade` never mutates `--plugin-dir`.
- **Required downstream checks**: Compile generated/patched `uni_modules` plugins inside HBuilderX as a custom Android debug base on a physical device, and replace placeholder markers in `chaos-regression.json` before executing `droid-chaos`.

## Contributing & license

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and [CHANGELOG.md](CHANGELOG.md). Released under the [MIT License](LICENSE).

See [PageGuard upgrade advisories / 16KB 升级建议](docs/pageguard.md) for native-byte hashes and supplier rebuild actions without changing upgrade exit semantics.
