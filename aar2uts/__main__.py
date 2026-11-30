"""Command-line interface for aar2uts."""

from __future__ import annotations

import argparse
import json
import sys
from typing import NoReturn, Sequence

from . import __version__
from .errors import Aar2UtsError, E_ARGUMENT
from .generator import generate_uts_plugin
from .parser import inspect_archive


class _JsonArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that raises structured Aar2UtsError on CLI syntax errors."""

    def error(self, message: str) -> NoReturn:
        raise Aar2UtsError(E_ARGUMENT, message)


def _build_parser() -> _JsonArgumentParser:
    parser = _JsonArgumentParser(
        prog="python -m aar2uts",
        description="Inspect Android .aar/.jar archives and scaffold uni-app UTS plugins.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"aar2uts {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    inspect_p = subparsers.add_parser(
        "inspect",
        help="Inspect an .aar or .jar archive (classes, callbacks, manifest, 16 KB ELF).",
    )
    inspect_p.add_argument("archive", help="Path to the .aar or .jar file.")
    inspect_p.add_argument(
        "--javap",
        action="store_true",
        help="Optionally invoke JDK javap if installed on PATH.",
    )

    gen_p = subparsers.add_parser(
        "generate",
        help="Generate a new uni-app UTS Android plugin scaffold from an .aar or .jar.",
    )
    gen_p.add_argument("archive", help="Path to the .aar or .jar file.")
    gen_p.add_argument(
        "--out",
        required=True,
        help="Path to the new output directory (must not already exist).",
    )
    gen_p.add_argument(
        "--plugin-id",
        default=None,
        help="Optional uni-app plugin ID (defaults to slug derived from filename/package).",
    )
    gen_p.add_argument(
        "--javap",
        action="store_true",
        help="Optionally invoke JDK javap if installed on PATH.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
        if args.command == "inspect":
            report = inspect_archive(args.archive, use_javap=args.javap)
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return 1 if report["status"] == "fail" else 0
        if args.command == "generate":
            result = generate_uts_plugin(
                args.archive,
                args.out,
                plugin_id=args.plugin_id,
                use_javap=args.javap,
            )
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0
        raise Aar2UtsError(E_ARGUMENT, f"Unknown command: {args.command}")
    except Aar2UtsError as err:
        print(json.dumps(err.to_dict(), indent=2, ensure_ascii=False), file=sys.stderr)
        return err.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
