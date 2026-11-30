# Contributing

Issues and pull requests are welcome in English or Simplified Chinese.

## Guidelines

- Keep core `aar2uts/` restricted to Python 3.11+ standard library modules with zero runtime package dependencies.
- Keep `server.py` decoupled with conditional `mcp` imports so core unit tests and helper contract checks run cleanly without installing `mcp`.
- Maintain strict evidence honesty: label synthetic test fixtures as synthetic, keep `elf64_count == 0` reported as `no_64bit_native_libs`, and state clearly that generated UTS scaffolds require HBuilderX custom debug base and physical Android device verification.
- Keep `README.md` and `README.zh-CN.md` synchronized when changing CLI behavior, flags, exit codes, or schemas.
- Never commit private vendor `.aar`/`.jar` binaries, AppIDs, or signing credentials.

## Local Verification

Run from the repository root with Python 3.11+:

```sh
python -B -m unittest discover -s tests -v
```

If testing the optional MCP stdio adapter locally:

```sh
pip install -r requirements-mcp.txt
python -B -m unittest discover -s tests -v
```
