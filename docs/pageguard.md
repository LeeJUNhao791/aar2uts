# PageGuard advisory fields in upgrade reports

`aar2uts upgrade` and the read-only upgrade API now add `pageguard` to the existing JSON report. There are no new flags, files, automatic patches, or dependency-coordinate guesses. The existing six artifacts and upgrade exit codes remain unchanged.

`pageguard.libraries.old` and `.new` contain the scanned native entry, ABI, actual native-byte `sha256`, whole-archive `archive_sha256`, ELF status, `source_kind: "unknown"`, and `remediation`. A new archive's failing 64-bit precompiled library gets `supplier_upgrade`; invalid/unreadable ELF gets `needs_evidence`; other entries get `none`. No byte hash is invented for an oversized entry that was not read. The page/JNI serialized library details also retain the native byte hash.

`pageguard.supplier_actions` lists only the candidate archive's failing libraries with both archive/native hashes, `action: "request_16kb_rebuilt_aar"`, and `issue_created: false`. A filename or `--plugin-dir` alone does not establish Maven or UTS origin. Use the Toolkit's separate PageGuard CLI when correlating APK/AAB bytes with resolved dependency evidence or explicitly mapped CMake sources.

Upgrade exit 0 means no detected new breaking change relative to the baseline. An unchanged 4KB library can therefore retain exit 0 **and** have a supplier action; the advisory does not silently redefine upgrade compatibility.

NDK r28+ defaults to 16KB ELF alignment. For r27 and lower, [Android's source-rebuild guidance](https://developer.android.com/guide/practices/page-sizes#compile-your-app-using-16-kb-elf-alignment) includes both `-Wl,-z,max-page-size=16384` and `-Wl,-z,common-page-size=16384`. Flags cannot fix an existing precompiled `.so`. Request a supported SDK/rebuilt AAR, then check final ELF/RELRO, APK ZIP packaging, AAB-to-APK delivery and 16KB runtime separately. The JSON keeps `final_apk_verified`, `relro_verified` and `device_verified` false.

中文：新增字段只提供原生库实际哈希和建议，不改变旧升级命令、输出文件或退出规则。旧有 4KB 问题即使没有新增破坏，也仍会列入供应商重编译清单；没有依赖清单或构建证据时不猜测 Maven/UTS 来源。没有自动改工程、修补预编译库或建立远端 issue。
