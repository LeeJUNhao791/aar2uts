# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.5.x` | Yes |
| `< 0.5.0` | No |

## Scope Boundaries

`aar2uts` statically parses untrusted Android `.aar` and `.jar` ZIP archives, text and binary AXML `AndroidManifest.xml` files, JVM `.class` bytecode, ELF32/ELF64 program headers and `.dynsym`/`.dynstr` tables, optional Toolkit AAR manifests, HarmonyOS `.har` (TAR/TGZ and ZIP) archives, `module.json5` JSON5 manifests, and read-only UTS/C++ sources (`harmony-audit`, `uts-parity`) offline using Python 3.11+ standard library modules (plus an optional local read-only MCP stdio adapter in `server.py`).

- **Static & offline scope**: Core commands (`inspect`, `generate`, `upgrade`, `audit-16k`, `harmony-audit`, `uts-parity`) run offline with zero third-party dependencies, do not run Gradle/DevEco/HBuilderX builds, do not load native `.so` libraries, refuse existing `--out` paths and symlinks (`uts-parity`), and never modify `--plugin-dir` or `--native-src` in place. `harmony-audit` and `uts-parity` also automatically redact host user paths (`<USER_HOME>`) and secret token prefixes (`<REDACTED_SECRET>`).
- **Optional `javap` fallback**: When the pure-Python `.class` parser cannot parse a class (or when `--javap` is passed), `inspect` and `generate` may invoke `javap` from `PATH` if available.

## Reporting a Vulnerability

If you discover a security issue (for example, zip-slip, archive bomb, or unbounded memory allocation, crashes on crafted AXML / `.class` / ELF headers, path traversal or overwrite bypass in `--out` or `--plugin-dir`, HTML/script injection in `report.html`, or argument injection in `javap` invocation or `server.py`), please report it privately via GitHub Security Advisories on `LeeJUNhao791/aar2uts` rather than opening a public issue.

**Do not attach** private signing keystores, proprietary vendor AARs or JARs, or unredacted local host paths.

Please include:
- A minimal synthetic reproduction case (or malformed AXML / `.class` / ELF header snippet).
- The Python version (and JDK version if `javap` was involved) and exact command-line flags used.
- Observed behavior vs. expected behavior.
