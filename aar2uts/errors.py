"""Stable error codes and exception types for aar2uts."""

from __future__ import annotations

E_ARGUMENT = "E_ARGUMENT"
E_NOT_FOUND = "E_NOT_FOUND"
E_ARCHIVE = "E_ARCHIVE"
E_OUTPUT_EXISTS = "E_OUTPUT_EXISTS"
E_OUTPUT_PARENT = "E_OUTPUT_PARENT"
E_IO = "E_IO"
E_PARSE = "E_PARSE"


class Aar2UtsError(Exception):
    """Structured error mapped to CLI exit code 2 and stderr JSON."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        path: str | None = None,
        exit_code: int = 2,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.path = path
        self.exit_code = exit_code

    def to_dict(self) -> dict[str, object]:
        error_obj: dict[str, object] = {
            "code": self.code,
            "message": self.message,
        }
        if self.path is not None:
            error_obj["path"] = self.path
        return {
            "schema_version": 1,
            "tool": "aar2uts",
            "status": "error",
            "error": error_obj,
        }
