"""Optional local stdio MCP adapter for the aar2uts read-only inspection & upgrade audit CLIs."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any

from aar2uts import __version__

try:
    from mcp.server import MCPServer
    from mcp.server.mcpserver.exceptions import ToolError
    from mcp.types import ToolAnnotations

    HAS_MCP = True
except ModuleNotFoundError:
    MCPServer = None  # type: ignore[assignment]
    ToolAnnotations = None  # type: ignore[assignment]
    HAS_MCP = False

    class ToolError(RuntimeError):
        """Fallback ToolError when the optional mcp package is not installed."""


ROOT = Path(__file__).resolve().parent
TOOL_NAME = "aar2uts_inspect"
UPGRADE_TOOL_NAME = "aar2uts_upgrade_audit"
TOOL_ANNOTATIONS: dict[str, bool] = {
    "read_only_hint": True,
    "open_world_hint": False,
}
TOOL_INPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "archive_path": {
            "type": "string",
            "description": (
                "Local path to an Android .aar or .jar archive. "
                "Relative paths resolve against the server launch working directory."
            ),
        },
    },
    "required": ["archive_path"],
    "additionalProperties": False,
}
UPGRADE_TOOL_INPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "old_archive": {
            "type": "string",
            "description": "Local path to baseline Android .aar or .jar archive.",
        },
        "new_archive": {
            "type": "string",
            "description": "Local path to candidate Android .aar or .jar archive.",
        },
        "allow_permission_additions": {
            "type": "boolean",
            "default": False,
            "description": "Treat newly added <uses-permission> entries as warnings instead of breaking changes.",
        },
    },
    "required": ["old_archive", "new_archive"],
    "additionalProperties": False,
}


@dataclass
class InspectResult:
    """Structured read-only inspection result returned by aar2uts_inspect."""

    exit_code: int
    report: dict[str, Any]


@dataclass
class UpgradeAuditResult:
    """Structured read-only upgrade audit result returned by aar2uts_upgrade_audit."""

    exit_code: int
    report: dict[str, Any]


def _cli_env() -> dict[str, str]:
    env = dict(os.environ)
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{ROOT}{os.pathsep}{existing}" if existing else str(ROOT)
    return env


def _run_json_cli(cmd: list[str], expected_statuses: dict[int, str]) -> tuple[int, dict[str, Any]]:
    try:
        completed = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=_cli_env(),
        )
    except (OSError, ValueError) as error:
        raise ToolError(f"Could not start aar2uts CLI: {error}") from error

    if completed.returncode not in expected_statuses:
        detail = completed.stderr.decode("utf-8", errors="replace").strip()
        raise ToolError(
            f"Unexpected aar2uts CLI exit code {completed.returncode}. {detail}".strip()
        )

    stream = completed.stderr if completed.returncode == 2 else completed.stdout
    expected_status = expected_statuses[completed.returncode]

    try:
        report = json.loads(stream)
    except (ValueError, RecursionError) as error:
        detail = completed.stderr.decode("utf-8", errors="replace").strip()
        raise ToolError(
            f"aar2uts CLI did not return valid JSON (exit {completed.returncode}). {detail}".strip()
        ) from error

    if (
        not isinstance(report, dict)
        or report.get("tool") != "aar2uts"
        or report.get("status") != expected_status
    ):
        raise ToolError(f"Unexpected aar2uts CLI response (exit {completed.returncode}).")

    return completed.returncode, report


def run_inspect_cli(archive_path: str) -> InspectResult:
    """Run `python -B -m aar2uts inspect -- <archive_path>` and validate JSON output."""
    if not isinstance(archive_path, str):
        raise ToolError("archive_path must be a string.")
    code, report = _run_json_cli(
        [sys.executable, "-B", "-m", "aar2uts", "inspect", "--", archive_path],
        {0: "pass", 1: "fail", 2: "error"},
    )
    return InspectResult(exit_code=code, report=report)


def run_upgrade_audit_cli(
    old_archive: str,
    new_archive: str,
    allow_permission_additions: bool = False,
) -> UpgradeAuditResult:
    """Run read-only upgrade audit without writing files and validate JSON output."""
    if not isinstance(old_archive, str) or not isinstance(new_archive, str):
        raise ToolError("old_archive and new_archive must be strings.")
    if not isinstance(allow_permission_additions, bool):
        raise ToolError("allow_permission_additions must be a boolean.")
    cmd = [sys.executable, "-B", "-m", "aar2uts._upgrade_readonly"]
    if allow_permission_additions:
        cmd.append("--allow-permission-additions")
    cmd.extend(["--", old_archive, new_archive])
    code, report = _run_json_cli(cmd, {0: "compatible", 1: "breaking", 2: "error"})
    return UpgradeAuditResult(exit_code=code, report=report)


def get_tool_contract() -> dict[str, Any]:
    """Return the static MCP tool metadata and input schema for aar2uts_inspect."""
    return {
        "name": TOOL_NAME,
        "annotations": dict(TOOL_ANNOTATIONS),
        "input_schema": TOOL_INPUT_SCHEMA,
        "has_mcp": HAS_MCP,
    }


def get_upgrade_tool_contract() -> dict[str, Any]:
    """Return the static MCP tool metadata and input schema for aar2uts_upgrade_audit."""
    return {
        "name": UPGRADE_TOOL_NAME,
        "annotations": dict(TOOL_ANNOTATIONS),
        "input_schema": UPGRADE_TOOL_INPUT_SCHEMA,
        "has_mcp": HAS_MCP,
    }


def aar2uts_inspect(archive_path: str) -> InspectResult:
    """Inspect a local Android .aar or .jar archive (read-only).

    All paths are local; relative paths use the server launch working directory.
    Returns the CLI exit code (0 pass, 1 16 KB ELF alignment fail, 2 input error)
    and complete JSON report. Does not generate files or verify device runtime behavior.
    """
    return run_inspect_cli(archive_path)


def aar2uts_upgrade_audit(
    old_archive: str,
    new_archive: str,
    allow_permission_additions: bool = False,
) -> UpgradeAuditResult:
    """Audit an Android .aar or .jar SDK upgrade in memory (strictly read-only).

    Compares old_archive -> new_archive across 16 KB ELF64 alignment, JNI symbols,
    JVM public/protected API, and AndroidManifest delta, plus UTS migration &
    droid-chaos draft summaries. Writes zero files and returns {exit_code, report}.
    """
    return run_upgrade_audit_cli(
        old_archive,
        new_archive,
        allow_permission_additions=allow_permission_additions,
    )


if HAS_MCP:
    mcp = MCPServer("aar2uts", version=__version__)
    _ro = ToolAnnotations(read_only_hint=True, open_world_hint=False)
    mcp.tool(annotations=_ro)(aar2uts_inspect)
    mcp.tool(annotations=_ro)(aar2uts_upgrade_audit)
else:
    mcp = None


def main() -> int:
    if not HAS_MCP or mcp is None:
        print(
            "Optional MCP dependency is not installed. Install with: pip install -r requirements-mcp.txt",
            file=sys.stderr,
        )
        return 2
    mcp.run(transport="stdio")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
