# Absolute plugin AAR audit

```sh
python -B -m aar2uts audit-16k path/to/uni_modules/plugin --json
python -B -m aar2uts audit-16k path/to/uni_modules/plugin --json \
  --aar-manifest path/to/resolved-aars.json --out path/to/new-evidence
```

This command inspects the **current** ELF64 PT_LOAD state of every direct
`utssdk/app-android/libs/*.aar` file plus every AAR explicitly listed in the
optional resolved dependency manifest. The plugin needs `package.json` with an
`id` and `utssdk/app-android/config.json`. Core operation is offline, standard
library Python 3.11+. It does not search caches, resolve Maven dependencies, run
Gradle, or modify the plugin. `--json` selects JSON; the default is a text
Markdown summary. Optional `--out` writes only `report.json` and `report.md` in
a new directory outside the plugin, with an existing parent. Existing targets
(including empty directories and symlinks) are refused. Write failures can
leave partial output; use a new directory when retrying.

## Exit codes and scope

| Exit | JSON status | Meaning |
| --- | --- | --- |
| 0 | `pass` | Every specified AAR input was checked, at least one supported ELF64 was found, and its PT_LOAD checks passed. |
| 1 | `fail` | The specified scope was completely checked and contains a failing ELF64 PT_LOAD check. |
| 2 | `unable` | Incomplete, missing, malformed or unsupported input, or no applicable ELF64 input. |

No ELF64 input uses `applicability: "not_applicable"`, `coverage: "no_native"`
and exit **2**, including Java-only and ELF32-only inputs. It never claims 16 KB
verification. A missing declared dependency, absent AAR bytes, unknown ABI,
ABI/ELF-machine mismatch, malformed ELF/ZIP/manifest, conflicting dependency
claims or unsupported dependency expression also returns 2. Incomplete scope
takes precedence over failure; any successfully inspected failing libraries
and supplier actions remain visible and CI must block exit 2 as well as 1.
CLI syntax/output-path errors retain the existing stderr JSON error contract.

`scope` is `local_bundled_aars` or `local_and_supplied_resolved_aars`.
`coverage: "complete"` and `dependency_coverage: "supplied_inputs_checked"`
refer only to these explicit bytes. Neither establishes a complete dependency
graph or covers other JARs, raw native files, final APKs, or libraries that a
build could download. `config.json.dependencies` must contain exact
`group:module:version` strings; every declared coordinate needs a matching
resolved manifest record and readable AAR bytes. Merely naming a local file
after a coordinate does not satisfy a dependency.

Unlike the relative `upgrade` audit, an unchanged pre-existing 4 KB ELF64 is
still **fail/1**. Existing `inspect`, `generate`, `upgrade`, Python APIs, and
MCP tools retain their contracts and defaults; no MCP tool was added.

## Explicit resolved evidence

The existing Android SDK Toolkit export format is accepted unchanged:

```json
{
  "consumer_configuration": ":app:debugRuntimeClasspath",
  "artifacts": [{"coordinate": "vendor:sdk:1.0", "path": "cache/sdk.aar"}]
}
```

Paths are absolute or relative to the manifest and cannot contain parent
segments. Records may alternatively have `uts_module` and `path` (no
`coordinate`); the module must contain a package id and the AAR must physically
reside under its `utssdk/app-android/libs`. There is a limit of 256 AAR inputs
and 1 MiB per JSON input. AAR size, ZIP path, CRC and uncompressed-size limits
reuse the existing parser. Recognized native paths are `jni/<abi>/<name>.so`
and `lib/<abi>/<name>.so`; supported Android ABIs are `arm64-v8a`, `x86_64`,
`armeabi-v7a`, and `x86`. Other `.so` paths/ABIs are unable, never silently clean.

The report binds plugin/package/config hashes, whole AAR SHA-256, full native
entry/ABI, native-byte SHA-256 and the existing ELF details. Distinct paths,
entries and bytes are retained even if vendor basenames match. A local bundle
location is recorded separately from `origin`, which remains `unknown` without
explicit resolved evidence. Supplied evidence records the manifest hash and
configuration plus an exact coordinate or verified UTS bundle location; it is
**not authenticated vendor authorship or proof of association with a build**.
No filename or POM guess establishes Maven origin or a transitive graph.

## Delivery boundaries and remediation

ELF64 checks reuse the existing scanner for PT_LOAD alignment, power of two and
offset/address congruence. A passing `p_align` check is not complete Android
16 KB compliance. RELRO, final APK ZIP packaging, AAB-to-APK delivery, JNI
loading, HBuilderX compilation, and runtime/device behavior remain unverified;
the JSON boundary flags stay false. AAR ZIP offsets are never presented as
final APK ZIP alignment.

Failing precompiled libraries produce `request_16kb_rebuilt_aar` actions tied
to archive/native hashes with `issue_created: false`. Obtain a supported
rebuilt AAR and recheck its final delivery. There are no automatic binary
patches, ABI deletions, `abiFilters` edits or vendor issue posts. See
[Android's source rebuild guidance](https://developer.android.com/guide/practices/page-sizes#compile-your-app-using-16-kb-elf-alignment).

中文：此命令是插件 AAR **当前状态**的绝对检查，不沿用旧 `upgrade` 的相对
兼容退出语义。只读扫描本地直接 `libs/*.aar` 与显式解析清单中的实际 AAR；
声明 Maven 坐标不能替代解析证据和依赖字节。完整受检范围通过为 0，发现不合规为 1，
缺失/不支持/损坏输入或没有适用 ELF64 为 2。无法完成时优先退出 2，已发现的失败库
仍保留。没有来源证据就显示 unknown，不声称传递依赖图、最终 APK、RELRO、UTS
编译或 16KB 设备运行已验证。不自动删除 ABI、修补二进制或建立供应商 issue。
