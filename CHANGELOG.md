# Changelog

Dates are recorded in UTC.

## Unreleased

## v0.1.0-preview.1 - 2026-11-30

- Add pure-Python 3.11+ standard-library Android `.aar` / `.jar` static inspection (`aar2uts inspect`), validating ZIP structure/paths and inspecting `AndroidManifest.xml` (text XML and binary AXML string-pool fallback), JVM `.class` bytecode (`0xCAFEBABE`), callback/listener interfaces, and ELF32/ELF64 `PT_LOAD` `p_align >= 16384` (reporting `elf64_count == 0` honestly as `no_64bit_native_libs`).
- Add create-only uni-app UTS Android plugin scaffold generator (`aar2uts generate <aar_or_jar> --out <new_dir> [--plugin-id <id>]`), emitting `package.json`, `utssdk/interface.uts`, `utssdk/app-android/index.uts`, `utssdk/app-android/config.json`, `utssdk/app-android/libs/<archive>`, and `README-generated.md` with `@UTSJS.keepAlive` and `activeSubscriptionId` staleness guard skeletons, strictly refusing to overwrite existing output paths (exit code `2`).
- Add optional decoupled read-only MCP stdio adapter (`server.py` exposing `aar2uts_inspect`, pinned in `requirements-mcp.txt` at `mcp==2.3.0`) and `SKILL.md`.
- Add pure-Python synthetic `.class`, ELF32/ELF64, binary AXML, `.jar`, and `.aar` fixture builders and `unittest` test suite covering manifest, bytecode, ELF alignment, scaffold generation, CLI exit codes, and MCP contract parity.
