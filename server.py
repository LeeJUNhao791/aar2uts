"""Optional local stdio MCP adapter for the aar2uts inspection CLI."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any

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


@dataclass
class InspectResult:
    """Structured read-only inspection result returned by aar2uts_inspect."""

    exit_code: int
    report: dict[str, Any]


def _cli_env() -> dict[str, str]:
    env = dict(os.environ)
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{ROOT}{os.pathsep}{existing}" if existing else str(ROOT)
    return env


def run_inspect_cli(archive_path: str) -> InspectResult:
    """Run `python -B -m aar2uts inspect -- <archive_path>` and validate JSON output."""
    if not isinstance(archive_path, str):
        raise ToolError("archive_path must be a string.")
    try:
        completed = subprocess.run(
            [sys.executable, "-B", "-m", "aar2uts", "inspect", "--", archive_path],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=_cli_env(),
        )
    except (OSError, ValueError) as error:
        raise ToolError(f"Could not start aar2uts CLI: {error}") from error

    if completed.returncode in (0, 1):
        stream = completed.stdout
        expected_status = "pass" if completed.returncode == 0 else "fail"
    elif completed.returncode == 2:
        stream = completed.stderr
        expected_status = "error"
    else:
        detail = completed.stderr.decode("utf-8", errors="replace").strip()
        raise ToolError(
            f"Unexpected aar2uts CLI exit code {completed.returncode}. {detail}".strip()
        )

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

    return InspectResult(exit_code=completed.returncode, report=report)


def get_tool_contract() -> dict[str, Any]:
    """Return the static MCP tool metadata and input schema without requiring mcp."""
    return {
        "name": TOOL_NAME,
        "annotations": dict(TOOL_ANNOTATIONS),
        "input_schema": TOOL_INPUT_SCHEMA,
        "has_mcp": HAS_MCP,
    }


def _aar2uts_inspect_impl(archive_path: str) -> InspectResult:
    """Inspect a local Android .aar or .jar archive (read-only).

    All paths are local; relative paths use the server launch working directory.
    Returns the CLI exit code (0 pass, 1 16 KB ELF alignment fail, 2 input error)
    and complete JSON report. Does not generate files or verify device runtime behavior.
    """
    return run_inspect_cli(archive_path)


if HAS_MCP:
    mcp = MCPServer("aar2uts")
    aar2uts_inspect = mcp.tool(
        annotations=ToolAnnotations(read_only_hint=True, open_world_hint=False)
    )(_aar2uts_inspect_impl)
else:
    mcp = None
    aar2uts_inspect = _aar2uts_inspect_impl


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
