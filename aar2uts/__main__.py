"""Command-line interface for aar2uts."""

from __future__ import annotations

import argparse
import json
import sys
from typing import NoReturn, Sequence

from . import __version__
from .audit16k import audit_plugin_16k, render_audit_markdown
from .errors import Aar2UtsError, E_ARGUMENT
from .generator import generate_uts_plugin
from .harmony_audit import redact_error_dict, render_harmony_text, run_harmony_audit_to_dir
from .parser import inspect_archive
from .upgrade import run_upgrade_to_dir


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

    audit_p = subparsers.add_parser("audit-16k", help="Audit the current ELF64 state of plugin AAR inputs (not an upgrade diff).")
    audit_p.add_argument("plugin_dir", help="Existing UTS plugin directory, inspected read-only.")
    audit_p.add_argument("--json", action="store_true", help="Print the structured audit report as JSON.")
    audit_p.add_argument("--aar-manifest", help="Explicit Toolkit-format resolved AAR dependency manifest.")
    audit_p.add_argument("--out", help="Optional new external directory for report.json and report.md.")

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
        "--thread-safe-callbacks", action="store_true",
        help="Opt-in uni-app Android/5.07 main-dispatch preview for direct single-method void/String callbacks.",
    )
    gen_p.add_argument(
        "--javap",
        action="store_true",
        help="Optionally invoke JDK javap if installed on PATH.",
    )

    upgrade_p = subparsers.add_parser(
        "upgrade",
        help="Audit an SDK upgrade across 16 KB ELF64, JNI, JVM API, and Manifest, plus UTS patch & droid-chaos draft.",
    )
    upgrade_p.add_argument("old_archive", help="Path to baseline .aar or .jar file.")
    upgrade_p.add_argument("new_archive", help="Path to candidate .aar or .jar file.")
    upgrade_p.add_argument(
        "--out",
        required=True,
        help="Path to the new output directory (must not already exist).",
    )
    upgrade_p.add_argument(
        "--plugin-dir",
        default=None,
        help="Optional path to an existing uni-app UTS plugin directory (inspected read-only).",
    )
    upgrade_p.add_argument(
        "--allow-permission-additions",
        action="store_true",
        help="Treat newly added <uses-permission> entries as warnings instead of breaking changes.",
    )
    upgrade_p.add_argument(
        "--javap",
        action="store_true",
        help="Optionally invoke JDK javap if installed on PATH.",
    )

    harmony_p = subparsers.add_parser(
        "harmony-audit",
        help="Audit Android AAR/JAR, UTS plugin, and C/C++ JNI sources for HarmonyOS NEXT NAPI & ArkTS parity.",
    )
    harmony_p.add_argument("archive", help="Path to the .aar or .jar file.")
    harmony_p.add_argument(
        "--plugin-dir",
        default=None,
        help="Optional existing uni-app UTS plugin directory (scanned strictly read-only).",
    )
    harmony_p.add_argument(
        "--native-src",
        default=None,
        help="Optional C/C++ native source directory (scanned strictly read-only).",
    )
    harmony_p.add_argument(
        "--out",
        default=None,
        help="Optional new output directory for reports & HarmonyOS scaffold (refuses existing paths).",
    )
    harmony_p.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Stdout report format: text (default) or json.",
    )
    harmony_p.add_argument(
        "--fail-on",
        choices=("high", "medium", "low"),
        default="high",
        help="Minimum severity threshold that causes exit code 1 (default: high).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    raw_argv = list(argv) if argv is not None else sys.argv[1:]
    is_harmony = bool(raw_argv and raw_argv[0] == "harmony-audit")
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
        if args.command == "inspect":
            report = inspect_archive(args.archive, use_javap=args.javap)
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return 1 if report["status"] == "fail" else 0
        if args.command == "audit-16k":
            report = audit_plugin_16k(args.plugin_dir, aar_manifest=args.aar_manifest, output_dir=args.out)
            print(json.dumps(report, indent=2, ensure_ascii=False) if args.json else render_audit_markdown(report))
            return int(report["exit_code"])
        if args.command == "generate":
            result = generate_uts_plugin(
                args.archive,
                args.out,
                plugin_id=args.plugin_id,
                use_javap=args.javap,
                thread_safe_callbacks=args.thread_safe_callbacks,
            )
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0
        if args.command == "upgrade":
            report = run_upgrade_to_dir(
                args.old_archive,
                args.new_archive,
                args.out,
                plugin_dir=args.plugin_dir,
                allow_permission_additions=args.allow_permission_additions,
                use_javap=args.javap,
            )
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return int(report["exit_code"])
        if args.command == "harmony-audit":
            report = run_harmony_audit_to_dir(
                args.archive,
                plugin_dir=args.plugin_dir,
                native_src=args.native_src,
                output_dir=args.out,
                fail_on=args.fail_on,
            )
            if args.format == "json":
                print(json.dumps(report, indent=2, ensure_ascii=False))
            else:
                print(render_harmony_text(report))
            return int(report["exit_code"])
        raise Aar2UtsError(E_ARGUMENT, f"Unknown command: {args.command}")
    except Aar2UtsError as err:
        payload = redact_error_dict(err.to_dict()) if is_harmony else err.to_dict()
        print(json.dumps(payload, indent=2, ensure_ascii=False), file=sys.stderr)
        return err.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
