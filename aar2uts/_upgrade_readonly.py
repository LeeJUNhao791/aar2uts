"""Internal strictly read-only JSON CLI entrypoint for MCP upgrade audit."""

from __future__ import annotations

import argparse
import json
import sys

from .errors import Aar2UtsError, E_ARGUMENT
from .upgrade import audit_archive_upgrade


class _JsonParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise Aar2UtsError(E_ARGUMENT, message)


def main(argv: list[str] | None = None) -> int:
    parser = _JsonParser(prog="python -m aar2uts._upgrade_readonly")
    parser.add_argument("old_archive")
    parser.add_argument("new_archive")
    parser.add_argument("--allow-permission-additions", action="store_true")
    try:
        args = parser.parse_args(argv)
        report = audit_archive_upgrade(
            args.old_archive,
            args.new_archive,
            allow_permission_additions=args.allow_permission_additions,
        )
        sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
        return int(report["exit_code"])
    except Aar2UtsError as err:
        sys.stderr.write(json.dumps(err.to_dict(), indent=2, ensure_ascii=False) + "\n")
        return err.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
