"""Offline uni-app x dual-platform UTS parity gate (Android <-> HarmonyOS NEXT).

Pure Python 3.11+ standard library only. Strictly read-only on <plugin-dir>,
create-only on --out, automatic host-path & secret redaction, and 3-state exit
contract (0 = pass, 1 = parity/compliance fail, 2 = unable/invalid input).

Rule families:
  UP1xx: interface.uts <-> app-android/index.uts & app-harmony/index.uts export & contract parity
  UP2xx: AndroidManifest.xml / config.json <-> app-harmony/module.json5 permission symmetry & metadata
  UP3xx: Dual-platform native binary ABI parity & Android 16 KB ELF64 alignment linkage
"""

from __future__ import annotations

import hashlib
import html
import io
import json
from pathlib import Path
import re
import tarfile
from typing import Any
from zipfile import BadZipFile, ZipFile
import zlib

from . import __version__
from .audit16k import _MAX_JSON_DEPTH, _check_json_nesting
from .elf_check import MAX_ELF_BYTES, PAGE_16K, inspect_elf_for_upgrade
from .errors import Aar2UtsError, E_ARCHIVE, E_ARGUMENT, E_IO, E_NOT_FOUND, E_OUTPUT_EXISTS, E_PARSE
from .harmony_audit import (
    _strip_comments_and_mask_strings,
    redact_text,
    redact_value,
)
from .manifest import parse_android_manifest
from .parser import MAX_ARCHIVE_BYTES, _validate_archive_entries
from .upgrade import _validate_upgrade_out_dir

MAX_UTS_FILE_BYTES = 4 * 1024 * 1024
MAX_NATIVE_FILES = 256
MAX_HAR_MEMBERS = 4096
MAX_HAR_TOTAL_UNCOMPRESSED = 256 * 1024 * 1024

UTS_PARITY_HTML_CSP = (
    "default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; "
    "base-uri 'none'; form-action 'none'"
)

SEVERITY_RANK: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
}

# Canonical sensitive permission capability groups mapping Android <-> HarmonyOS NEXT.
PERMISSION_CAPABILITY_GROUPS: dict[str, dict[str, Any]] = {
    "bluetooth": {
        "label": "Bluetooth",
        "android": frozenset({
            "android.permission.BLUETOOTH",
            "android.permission.BLUETOOTH_ADMIN",
            "android.permission.BLUETOOTH_SCAN",
            "android.permission.BLUETOOTH_CONNECT",
            "android.permission.BLUETOOTH_ADVERTISE",
        }),
        "harmony": frozenset({
            "ohos.permission.ACCESS_BLUETOOTH",
            "ohos.permission.USE_BLUETOOTH",
            "ohos.permission.DISCOVER_BLUETOOTH",
        }),
        "recommended_harmony": ("ohos.permission.ACCESS_BLUETOOTH",),
        "recommended_android": ("android.permission.BLUETOOTH_SCAN", "android.permission.BLUETOOTH_CONNECT"),
    },
    "camera": {
        "label": "Camera",
        "android": frozenset({"android.permission.CAMERA"}),
        "harmony": frozenset({"ohos.permission.CAMERA"}),
        "recommended_harmony": ("ohos.permission.CAMERA",),
        "recommended_android": ("android.permission.CAMERA",),
    },
    "location": {
        "label": "Location",
        "android": frozenset({
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.ACCESS_BACKGROUND_LOCATION",
        }),
        "harmony": frozenset({
            "ohos.permission.APPROXIMATELY_LOCATION",
            "ohos.permission.LOCATION",
            "ohos.permission.LOCATION_IN_BACKGROUND",
        }),
        "recommended_harmony": ("ohos.permission.APPROXIMATELY_LOCATION", "ohos.permission.LOCATION"),
        "recommended_android": ("android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION"),
    },
    "microphone": {
        "label": "Microphone",
        "android": frozenset({"android.permission.RECORD_AUDIO"}),
        "harmony": frozenset({"ohos.permission.MICROPHONE"}),
        "recommended_harmony": ("ohos.permission.MICROPHONE",),
        "recommended_android": ("android.permission.RECORD_AUDIO",),
    },
    "storage_media": {
        "label": "Storage / Media",
        "android": frozenset({
            "android.permission.READ_EXTERNAL_STORAGE",
            "android.permission.WRITE_EXTERNAL_STORAGE",
            "android.permission.READ_MEDIA_IMAGES",
            "android.permission.READ_MEDIA_VIDEO",
            "android.permission.READ_MEDIA_AUDIO",
            "android.permission.MANAGE_EXTERNAL_STORAGE",
        }),
        "harmony": frozenset({
            "ohos.permission.READ_IMAGEVIDEO",
            "ohos.permission.WRITE_IMAGEVIDEO",
            "ohos.permission.READ_AUDIO",
            "ohos.permission.WRITE_AUDIO",
            "ohos.permission.READ_MEDIA",
            "ohos.permission.WRITE_MEDIA",
            "ohos.permission.FILE_ACCESS_PERSIST",
        }),
        "recommended_harmony": ("ohos.permission.READ_IMAGEVIDEO", "ohos.permission.WRITE_IMAGEVIDEO"),
        "recommended_android": ("android.permission.READ_MEDIA_IMAGES", "android.permission.READ_EXTERNAL_STORAGE"),
    },
    "contacts": {
        "label": "Contacts",
        "android": frozenset({
            "android.permission.READ_CONTACTS",
            "android.permission.WRITE_CONTACTS",
        }),
        "harmony": frozenset({
            "ohos.permission.READ_CONTACTS",
            "ohos.permission.WRITE_CONTACTS",
        }),
        "recommended_harmony": ("ohos.permission.READ_CONTACTS",),
        "recommended_android": ("android.permission.READ_CONTACTS",),
    },
    "calendar": {
        "label": "Calendar",
        "android": frozenset({
            "android.permission.READ_CALENDAR",
            "android.permission.WRITE_CALENDAR",
        }),
        "harmony": frozenset({
            "ohos.permission.READ_CALENDAR",
            "ohos.permission.WRITE_CALENDAR",
            "ohos.permission.READ_WHOLE_CALENDAR",
            "ohos.permission.WRITE_WHOLE_CALENDAR",
        }),
        "recommended_harmony": ("ohos.permission.READ_CALENDAR",),
        "recommended_android": ("android.permission.READ_CALENDAR",),
    },
    "sensors_health": {
        "label": "Sensors / Health",
        "android": frozenset({
            "android.permission.BODY_SENSORS",
            "android.permission.ACTIVITY_RECOGNITION",
        }),
        "harmony": frozenset({
            "ohos.permission.READ_HEALTH_DATA",
            "ohos.permission.ACTIVITY_MOTION",
        }),
        "recommended_harmony": ("ohos.permission.ACTIVITY_MOTION",),
        "recommended_android": ("android.permission.ACTIVITY_RECOGNITION",),
    },
    "biometrics": {
        "label": "Biometrics",
        "android": frozenset({
            "android.permission.USE_BIOMETRIC",
            "android.permission.USE_FINGERPRINT",
        }),
        "harmony": frozenset({"ohos.permission.ACCESS_BIOMETRIC"}),
        "recommended_harmony": ("ohos.permission.ACCESS_BIOMETRIC",),
        "recommended_android": ("android.permission.USE_BIOMETRIC",),
    },
}

# HarmonyOS NEXT user_grant permissions that require `reason` + `usedScene` in module.json5.
HARMONY_USER_GRANT_PERMISSIONS: frozenset[str] = frozenset({
    "ohos.permission.ACCESS_BLUETOOTH",
    "ohos.permission.CAMERA",
    "ohos.permission.APPROXIMATELY_LOCATION",
    "ohos.permission.LOCATION",
    "ohos.permission.LOCATION_IN_BACKGROUND",
    "ohos.permission.MICROPHONE",
    "ohos.permission.READ_IMAGEVIDEO",
    "ohos.permission.WRITE_IMAGEVIDEO",
    "ohos.permission.READ_AUDIO",
    "ohos.permission.WRITE_AUDIO",
    "ohos.permission.READ_MEDIA",
    "ohos.permission.WRITE_MEDIA",
    "ohos.permission.READ_CONTACTS",
    "ohos.permission.WRITE_CONTACTS",
    "ohos.permission.READ_CALENDAR",
    "ohos.permission.WRITE_CALENDAR",
    "ohos.permission.READ_WHOLE_CALENDAR",
    "ohos.permission.WRITE_WHOLE_CALENDAR",
    "ohos.permission.READ_HEALTH_DATA",
    "ohos.permission.ACTIVITY_MOTION",
    "ohos.permission.DISTRIBUTED_DATASYNC",
    "ohos.permission.READ_PASTEBOARD",
    "ohos.permission.APP_TRACKING_CONSENT",
    "ohos.permission.MEDIA_LOCATION",
})

LEGACY_HARMONY_ABIS: frozenset[str] = frozenset({"armeabi", "armeabi-v7a", "x86", "x86_64"})
SUPPORTED_HARMONY_ABIS: frozenset[str] = frozenset({"arm64-v8a"})
KNOWN_NATIVE_ABIS: frozenset[str] = frozenset({"arm64-v8a", "armeabi-v7a", "armeabi", "x86", "x86_64", "riscv64"})

_ANDROID_PERM_RE = re.compile(r"android\.permission\.[A-Z0-9_]+")
_ERROR_CODE_IDENT_RE = re.compile(r"^(?:ERR_[A-Z0-9_]+|[A-Za-z0-9_]*(?:ErrorCode|ErrCode))$")
_REEXPORT_STAR_RE = re.compile(
    r"^[ \t]*export\s+\*\s+from\s+['\"]([^'\"]+)['\"]",
    re.MULTILINE,
)
_REEXPORT_NAMED_RE = re.compile(
    r"^[ \t]*export\s+(?:type\s+)?\{([^}]*)\}(?:\s+from\s+['\"]([^'\"]+)['\"])?",
    re.MULTILINE,
)
_EXPORT_INTERFACE_RE = re.compile(
    r"^[ \t]*export\s+(?:declare\s+)?interface\s+([A-Za-z_][A-Za-z0-9_]*)\b",
    re.MULTILINE,
)
_EXPORT_ENUM_RE = re.compile(
    r"^[ \t]*export\s+(?:declare\s+)?(?:const\s+)?enum\s+([A-Za-z_][A-Za-z0-9_]*)\b",
    re.MULTILINE,
)
_EXPORT_TYPE_RE = re.compile(
    r"^[ \t]*export\s+(?:declare\s+)?type\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*=\s*([^\n;]+)",
    re.MULTILINE,
)
_EXPORT_FUNC_RE = re.compile(
    r"^[ \t]*export\s+(?:default\s+)?(?:declare\s+)?(async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\(",
    re.MULTILINE,
)
_EXPORT_CONST_RE = re.compile(
    r"^[ \t]*export\s+(?:declare\s+)?(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]*)\b([^=\n;]*)(?:=\s*([^\n]+))?",
    re.MULTILINE,
)
_FUNC_TYPE_RHS_RE = re.compile(r"^\s*(?:<[^>]*>)?\s*\(([^)]*)\)\s*=>\s*(.+)$")
_PROMISE_RET_RE = re.compile(r"\bPromise\s*<")
_UNIERROR_OR_ERRCODE_USE_RE = re.compile(
    r"(?:\bnew\s+\w*(?:UniError|FailImpl|Error)\b|\bERR_[A-Z0-9_]+\b|\berrCode\b|\berrorCode\b|\bcode\s*:\s*(?:[1-9]\d{2,}|ERR_[A-Z0-9_]+))"
)


def _line_of_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _validate_plugin_root(plugin_dir: str | Path) -> tuple[Path, Path, str]:
    """Validate <plugin-dir> read-only and return (resolved_root, utssdk_dir, layout)."""
    raw = str(plugin_dir)
    if not raw.strip() or "\x00" in raw:
        raise Aar2UtsError(E_ARGUMENT, "Invalid plugin directory path.")
    target = Path(plugin_dir)
    if target.is_symlink():
        raise Aar2UtsError(
            E_ARGUMENT,
            redact_text(f"Refusing symlink plugin directory: {raw}"),
            path=redact_text(raw),
        )
    if not target.exists():
        raise Aar2UtsError(
            E_NOT_FOUND,
            redact_text(f"UTS plugin directory not found: {raw}"),
            path=redact_text(raw),
        )
    if not target.is_dir():
        raise Aar2UtsError(
            E_NOT_FOUND,
            redact_text(f"UTS plugin path is not a directory: {raw}"),
            path=redact_text(raw),
        )

    resolved_root = target.resolve()
    utssdk_sub = resolved_root / "utssdk"
    if utssdk_sub.is_symlink():
        raise Aar2UtsError(
            E_ARGUMENT,
            "Refusing symlink 'utssdk' directory inside plugin.",
            path=redact_text(str(utssdk_sub)),
        )
    if utssdk_sub.is_dir():
        utssdk_dir = utssdk_sub
        layout = "plugin_root"
    else:
        utssdk_dir = resolved_root
        layout = "utssdk_dir"

    # Reject symlinks on primary subdirs/files before deciding validity.
    for probe_name in ("interface.uts", "app-android", "app-harmony"):
        probe = utssdk_dir / probe_name
        if probe.is_symlink():
            raise Aar2UtsError(
                E_ARGUMENT,
                redact_text(f"Refusing symlink inside UTS plugin: {probe_name}"),
                path=redact_text(str(probe)),
            )

    has_marker = (
        (utssdk_dir / "interface.uts").is_file()
        or (utssdk_dir / "app-android").is_dir()
        or (utssdk_dir / "app-harmony").is_dir()
    )
    if not has_marker:
        raise Aar2UtsError(
            E_NOT_FOUND,
            redact_text(
                f"Directory does not look like a uni-app UTS plugin (expected utssdk/interface.uts, "
                f"app-android/, or app-harmony/): {raw}"
            ),
            path=redact_text(raw),
        )
    return resolved_root, utssdk_dir, layout


def _ensure_safe_inside_root(candidate: Path, resolved_root: Path) -> Path:
    if candidate.is_symlink():
        raise Aar2UtsError(
            E_ARGUMENT,
            redact_text(f"Refusing symlink inside UTS plugin: {candidate.name}"),
        )
    try:
        real = candidate.resolve()
    except OSError as exc:
        raise Aar2UtsError(E_IO, redact_text(f"Could not resolve path inside plugin: {exc}")) from exc
    if not real.is_relative_to(resolved_root):
        raise Aar2UtsError(
            E_ARGUMENT,
            redact_text(f"Refusing path escaping UTS plugin root: {candidate.name}"),
        )
    return real


def _scan_dir_for_symlinks(directory: Path, resolved_root: Path) -> None:
    """Recursively refuse any symlink inside scanned plugin subdirectories."""
    if not directory.exists():
        return
    _ensure_safe_inside_root(directory, resolved_root)
    stack = [directory]
    while stack:
        current = stack.pop()
        try:
            entries = sorted(current.iterdir(), key=lambda p: p.name)
        except OSError as exc:
            raise Aar2UtsError(E_IO, redact_text(f"Could not list directory {current.name}: {exc}")) from exc
        for entry in entries:
            if entry.is_symlink():
                raise Aar2UtsError(
                    E_ARGUMENT,
                    redact_text(f"Refusing symlink inside UTS plugin: {entry.name}"),
                )
            real = entry.resolve()
            if not real.is_relative_to(resolved_root):
                raise Aar2UtsError(
                    E_ARGUMENT,
                    redact_text(f"Refusing path escaping UTS plugin root: {entry.name}"),
                )
            if entry.is_dir():
                stack.append(entry)


def _read_text_bounded(path: Path, resolved_root: Path, *, max_bytes: int = MAX_UTS_FILE_BYTES) -> str:
    real = _ensure_safe_inside_root(path, resolved_root)
    try:
        size = real.stat().st_size
        if size > max_bytes:
            raise Aar2UtsError(
                E_IO,
                redact_text(f"File {path.name} exceeds maximum size ({size} > {max_bytes} bytes)."),
            )
        return real.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise Aar2UtsError(E_IO, redact_text(f"Could not read {path.name}: {exc}")) from exc


def _read_bytes_bounded(path: Path, resolved_root: Path, *, max_bytes: int = MAX_ARCHIVE_BYTES) -> bytes:
    real = _ensure_safe_inside_root(path, resolved_root)
    try:
        size = real.stat().st_size
        if size > max_bytes:
            raise Aar2UtsError(
                E_ARCHIVE,
                redact_text(f"File {path.name} exceeds maximum size ({size} > {max_bytes} bytes)."),
            )
        return real.read_bytes()
    except OSError as exc:
        raise Aar2UtsError(E_IO, redact_text(f"Could not read {path.name}: {exc}")) from exc


def _parse_json5_object(raw_text: str, *, label: str) -> dict[str, Any]:
    """Parse a JSON or JSON5 object (comments, trailing commas, single quotes, unquoted keys) using stdlib only."""
    raw_bytes = raw_text.encode("utf-8")
    try:
        _check_json_nesting(raw_bytes, Path(label))
    except ValueError as exc:
        raise Aar2UtsError(E_PARSE, redact_text(str(exc))) from exc

    # Pass 1: strip // and /* */ comments and normalize single-quoted strings to double-quoted strings.
    out: list[str] = []
    n = len(raw_text)
    i = 0
    while i < n:
        ch = raw_text[i]
        nxt = raw_text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and raw_text[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (raw_text[i] == "*" and raw_text[i + 1] == "/"):
                i += 1
            i += 2
            continue
        if ch == '"':
            out.append(ch)
            i += 1
            while i < n:
                c = raw_text[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(raw_text[i + 1])
                    i += 2
                    continue
                i += 1
                if c == '"':
                    break
            continue
        if ch == "'":
            out.append('"')
            i += 1
            while i < n:
                c = raw_text[i]
                if c == "\\" and i + 1 < n:
                    esc = raw_text[i + 1]
                    if esc == "'":
                        out.append("'")
                    elif esc == '"':
                        out.append('\\"')
                    else:
                        out.append("\\" + esc)
                    i += 2
                    continue
                if c == '"':
                    out.append('\\"')
                    i += 1
                    continue
                if c == "'":
                    out.append('"')
                    i += 1
                    break
                out.append(c)
                i += 1
            continue
        out.append(ch)
        i += 1

    cleaned = "".join(out)

    # Pass 2: quote unquoted object keys outside strings (e.g. `{ name: "foo" }` -> `{ "name": "foo" }`).
    def _quote_unquoted_keys(src: str) -> str:
        res: list[str] = []
        idx = 0
        length = len(src)
        while idx < length:
            c = src[idx]
            if c == '"':
                start = idx
                idx += 1
                while idx < length:
                    if src[idx] == "\\" and idx + 1 < length:
                        idx += 2
                        continue
                    if src[idx] == '"':
                        idx += 1
                        break
                    idx += 1
                res.append(src[start:idx])
                continue
            if c in "{,":
                res.append(c)
                idx += 1
                ws_start = idx
                while idx < length and src[idx] in " \t\r\n":
                    idx += 1
                res.append(src[ws_start:idx])
                if idx < length and (src[idx].isalpha() or src[idx] in "_$"):
                    key_start = idx
                    idx += 1
                    while idx < length and (src[idx].isalnum() or src[idx] in "_$"):
                        idx += 1
                    key = src[key_start:idx]
                    after_ws_start = idx
                    while idx < length and src[idx] in " \t\r\n":
                        idx += 1
                    if idx < length and src[idx] == ":":
                        res.append(f'"{key}"')
                        res.append(src[after_ws_start:idx])
                    else:
                        res.append(key)
                        res.append(src[after_ws_start:idx])
                continue
            res.append(c)
            idx += 1
        return "".join(res)

    cleaned = _quote_unquoted_keys(cleaned)

    # Pass 3: strip trailing commas before } or ] outside strings.
    def _strip_trailing_commas(src: str) -> str:
        res: list[str] = []
        idx = 0
        length = len(src)
        while idx < length:
            c = src[idx]
            if c == '"':
                start = idx
                idx += 1
                while idx < length:
                    if src[idx] == "\\" and idx + 1 < length:
                        idx += 2
                        continue
                    if src[idx] == '"':
                        idx += 1
                        break
                    idx += 1
                res.append(src[start:idx])
                continue
            if c == ",":
                look = idx + 1
                while look < length and src[look] in " \t\r\n":
                    look += 1
                if look < length and src[look] in "}]":
                    idx += 1
                    continue
            res.append(c)
            idx += 1
        return "".join(res)

    cleaned = _strip_trailing_commas(cleaned)
    try:
        parsed = json.loads(cleaned)
    except (ValueError, RecursionError) as exc:
        raise Aar2UtsError(E_PARSE, redact_text(f"Invalid JSON/JSON5 in {label}: {exc}")) from exc
    if not isinstance(parsed, dict):
        raise Aar2UtsError(E_PARSE, redact_text(f"Expected top-level JSON object in {label}."))
    return parsed


def _split_top_level_params(params_str: str) -> list[dict[str, Any]]:
    """Split a TypeScript/UTS parameter list respecting nested <>, (), {}, []."""
    stripped = params_str.strip()
    if not stripped:
        return []
    parts: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in stripped:
        if ch in "<({[":
            depth += 1
        elif ch in ">)}]":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            item = "".join(buf).strip()
            if item:
                parts.append(item)
            buf = []
            continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)

    parsed: list[dict[str, Any]] = []
    for raw_param in parts:
        is_rest = raw_param.startswith("...")
        token = raw_param[3:].strip() if is_rest else raw_param
        # Split top-level `=` (default value) outside brackets/generics.
        has_default = False
        depth = 0
        lhs = token
        for idx, ch in enumerate(token):
            if ch in "<({[":
                depth += 1
            elif ch in ">)}]":
                depth = max(0, depth - 1)
            elif ch == "=" and depth == 0:
                # Ignore `=>` inside function type annotations.
                if idx + 1 < len(token) and token[idx + 1] == ">":
                    continue
                has_default = True
                lhs = token[:idx].strip()
                break
        # Split parameter name and type on first top-level `:`.
        name_part = lhs
        type_part = ""
        depth = 0
        for idx, ch in enumerate(lhs):
            if ch in "<({[":
                depth += 1
            elif ch in ">)}]":
                depth = max(0, depth - 1)
            elif ch == ":" and depth == 0:
                name_part = lhs[:idx].strip()
                type_part = lhs[idx + 1 :].strip()
                break
        is_optional = name_part.endswith("?") or has_default or is_rest
        clean_name = name_part.rstrip("?").strip()
        parsed.append({
            "name": clean_name,
            "type": type_part,
            "optional": is_optional,
            "rest": is_rest,
        })
    return parsed


def _find_balanced_end(text: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    for idx in range(open_idx, len(text)):
        ch = text[idx]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return idx
    return -1


def _extract_function_signature_after_open_paren(
    code_no_strings: str,
    code_no_comments: str,
    open_paren_idx: int,
    *,
    is_async: bool,
) -> tuple[list[dict[str, Any]], str, bool, str]:
    close_paren = _find_balanced_end(code_no_strings, open_paren_idx, "(", ")")
    if close_paren == -1:
        return [], "", is_async, ""
    params_raw = code_no_comments[open_paren_idx + 1 : close_paren]
    params = _split_top_level_params(params_raw)

    # Read return type between `)` and `{` or `=>` or `;` or newline.
    rest_masked = code_no_strings[close_paren + 1 :]
    rest_clean = code_no_comments[close_paren + 1 :]
    ret_type = ""
    body_start_rel: int | None = None
    body_text = ""

    # Locate `{` or `=>` or `;`
    m_colon = re.match(r"^\s*:", rest_masked)
    cursor = 0
    if m_colon:
        cursor = m_colon.end()
        depth = 0
        end_ret = len(rest_masked)
        idx = cursor
        while idx < len(rest_masked):
            ch = rest_masked[idx]
            nxt = rest_masked[idx + 1] if idx + 1 < len(rest_masked) else ""
            if ch in "<([":
                depth += 1
            elif ch in ">)]":
                depth = max(0, depth - 1)
            elif ch == "{" and depth == 0:
                # Could be an object type return or function body. Look ahead:
                # In UTS, function bodies are `{` after a type name; treat `{` as body if we already saw non-empty type.
                if rest_clean[cursor:idx].strip():
                    end_ret = idx
                    body_start_rel = idx
                    break
                depth += 1
            elif ch == "}" and depth > 0:
                depth -= 1
            elif ch == ";" and depth == 0:
                end_ret = idx
                break
            elif ch == "=" and nxt == ">" and depth == 0:
                # Arrow function return type ends before `=>` unless inside function type `(x) => y`
                # If we haven't seen `{` or `=`, check if this `=>` starts the arrow body.
                end_ret = idx
                body_start_rel = idx + 2
                break
            elif ch == "\n" and depth == 0 and rest_clean[cursor:idx].strip():
                # Check if next non-space starts with `{`
                look = idx + 1
                while look < len(rest_masked) and rest_masked[look] in " \t\r\n":
                    look += 1
                if look < len(rest_masked) and rest_masked[look] == "{":
                    end_ret = idx
                    body_start_rel = look
                    break
                end_ret = idx
                break
            idx += 1
        ret_type = rest_clean[cursor:end_ret].strip()
    else:
        # No explicit return type; look for `{` or `=>`.
        m_body = re.match(r"^\s*(\{|=>)", rest_masked)
        if m_body:
            body_start_rel = m_body.start(1) if m_body.group(1) == "{" else m_body.end(1)

    if body_start_rel is not None:
        abs_body = close_paren + 1 + body_start_rel
        # Skip whitespace after `=>`
        while abs_body < len(code_no_strings) and code_no_strings[abs_body] in " \t\r\n":
            abs_body += 1
        if abs_body < len(code_no_strings) and code_no_strings[abs_body] == "{":
            body_end = _find_balanced_end(code_no_strings, abs_body, "{", "}")
            if body_end != -1:
                body_text = code_no_comments[abs_body : body_end + 1]
        else:
            nl = code_no_strings.find("\n", abs_body)
            body_text = code_no_comments[abs_body : (nl if nl != -1 else len(code_no_comments))]

    returns_promise = bool(
        is_async
        or _PROMISE_RET_RE.search(ret_type)
        or re.search(r"\bnew\s+Promise\b|\bPromise\.(?:resolve|reject)\b", body_text)
    )
    return params, ret_type, returns_promise, body_text


def _parse_uts_exports(source: str, *, rel_path: str) -> dict[str, Any]:
    """Parse exported functions, types, interfaces, enums, consts, error codes, and re-exports from a .uts file."""
    no_comments, no_strings = _strip_comments_and_mask_strings(source)

    functions: dict[str, dict[str, Any]] = {}
    types: dict[str, dict[str, Any]] = {}
    consts: dict[str, dict[str, Any]] = {}
    error_codes: set[str] = set()
    reexport_star_targets: list[str] = []
    reexported_names: set[str] = set()
    imported_names: set[str] = set()

    # Track imports so we know when an implementation uses types from interface.uts.
    for m_imp in re.finditer(r"^\s*import\s+(?:type\s+)?\{([^}]*)\}\s+from\s+['\"]([^'\"]+)['\"]", no_comments, re.MULTILINE):
        for raw_item in m_imp.group(1).split(","):
            tok = raw_item.strip()
            if not tok:
                continue
            name = tok.split(" as ")[0].strip()
            if name:
                imported_names.add(name)

    for m_star in _REEXPORT_STAR_RE.finditer(no_comments):
        reexport_star_targets.append(m_star.group(1).strip())

    for m_named in _REEXPORT_NAMED_RE.finditer(no_comments):
        for raw_item in m_named.group(1).split(","):
            tok = raw_item.strip()
            if not tok:
                continue
            parts = tok.split(" as ")
            exported_name = parts[-1].strip()
            if exported_name:
                reexported_names.add(exported_name)

    # 1. `export [async] [declare] function name(...)`
    for m_fn in _EXPORT_FUNC_RE.finditer(no_strings):
        is_async = bool(m_fn.group(1))
        name = m_fn.group(2)
        open_paren = m_fn.end() - 1
        line = _line_of_offset(no_strings, m_fn.start())
        params, ret_type, returns_promise, body_text = _extract_function_signature_after_open_paren(
            no_strings, no_comments, open_paren, is_async=is_async
        )
        req_count = sum(1 for p in params if not p["optional"])
        has_err_handling = bool(_UNIERROR_OR_ERRCODE_USE_RE.search(body_text))
        functions[name] = {
            "name": name,
            "kind": "function",
            "line": line,
            "is_async": is_async,
            "returns_promise": returns_promise,
            "params": params,
            "required_params": req_count,
            "total_params": len(params),
            "return_type": ret_type,
            "has_error_code_handling": has_err_handling,
            "location": rel_path,
        }

    # 2. `export interface Name`
    for m_iface in _EXPORT_INTERFACE_RE.finditer(no_strings):
        name = m_iface.group(1)
        line = _line_of_offset(no_strings, m_iface.start())
        is_err = bool(_ERROR_CODE_IDENT_RE.match(name))
        types[name] = {
            "name": name,
            "kind": "interface",
            "line": line,
            "is_error_code": is_err,
            "location": rel_path,
        }
        if is_err:
            error_codes.add(name)

    # 3. `export enum Name`
    for m_enum in _EXPORT_ENUM_RE.finditer(no_strings):
        name = m_enum.group(1)
        line = _line_of_offset(no_strings, m_enum.start())
        is_err = bool(_ERROR_CODE_IDENT_RE.match(name)) or "error" in name.lower()
        types[name] = {
            "name": name,
            "kind": "enum",
            "line": line,
            "is_error_code": is_err,
            "location": rel_path,
        }
        if is_err:
            error_codes.add(name)
            # Extract enum member names inside `{ ... }`.
            brace_open = no_strings.find("{", m_enum.end())
            if brace_open != -1:
                brace_end = _find_balanced_end(no_strings, brace_open, "{", "}")
                if brace_end != -1:
                    enum_body = no_comments[brace_open + 1 : brace_end]
                    for m_mem in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|,|$)", enum_body):
                        error_codes.add(m_mem.group(1))

    # 4. `export type Name = ...`
    for m_type in _EXPORT_TYPE_RE.finditer(no_comments):
        name = m_type.group(1)
        rhs = m_type.group(2).strip().rstrip(";")
        line = _line_of_offset(no_comments, m_type.start())
        is_err = bool(_ERROR_CODE_IDENT_RE.match(name))
        m_fn_type = _FUNC_TYPE_RHS_RE.match(rhs)
        types[name] = {
            "name": name,
            "kind": "function_type" if m_fn_type else "type",
            "line": line,
            "is_error_code": is_err,
            "rhs": rhs,
            "location": rel_path,
        }
        if m_fn_type:
            params = _split_top_level_params(m_fn_type.group(1))
            ret_type = m_fn_type.group(2).strip()
            types[name]["params"] = params
            types[name]["required_params"] = sum(1 for p in params if not p["optional"])
            types[name]["total_params"] = len(params)
            types[name]["returns_promise"] = bool(_PROMISE_RET_RE.search(ret_type))
            types[name]["return_type"] = ret_type
        if is_err:
            error_codes.add(name)

    # 5. `export const name [: Type] = ...` (detect both function bindings and error-code constants)
    for m_const in _EXPORT_CONST_RE.finditer(no_comments):
        name = m_const.group(1)
        ann = (m_const.group(2) or "").strip()
        rhs = (m_const.group(3) or "").strip()
        line = _line_of_offset(no_comments, m_const.start())

        # Check if RHS is `function(...)` or `async function(...)` or `async (...) =>` or `(...) =>`
        m_rhs_fn = re.match(r"^(async\s+)?function\s*\(", rhs)
        m_rhs_arrow = re.match(r"^(async\s+)?\(", rhs) if "=>" in rhs else None
        if m_rhs_fn or m_rhs_arrow:
            is_async = bool((m_rhs_fn or m_rhs_arrow).group(1))  # type: ignore[union-attr]
            # Locate exact `(` inside no_strings from m_const.start()
            eq_idx = no_strings.find("=", m_const.start())
            open_paren = no_strings.find("(", eq_idx) if eq_idx != -1 else -1
            if open_paren != -1:
                params, ret_type, returns_promise, body_text = _extract_function_signature_after_open_paren(
                    no_strings, no_comments, open_paren, is_async=is_async
                )
                req_count = sum(1 for p in params if not p["optional"])
                has_err_handling = bool(_UNIERROR_OR_ERRCODE_USE_RE.search(body_text))
                functions[name] = {
                    "name": name,
                    "kind": "const_function",
                    "line": line,
                    "is_async": is_async,
                    "returns_promise": returns_promise,
                    "params": params,
                    "required_params": req_count,
                    "total_params": len(params),
                    "return_type": ret_type,
                    "type_annotation": ann.lstrip(":").strip(),
                    "has_error_code_handling": has_err_handling,
                    "location": rel_path,
                }
                continue

        is_err = bool(_ERROR_CODE_IDENT_RE.match(name))
        consts[name] = {
            "name": name,
            "line": line,
            "is_error_code": is_err,
            "location": rel_path,
        }
        if is_err:
            error_codes.add(name)

    reexports_interface = any(
        target.endswith("interface") or target.endswith("interface.uts")
        for target in reexport_star_targets
    )

    return {
        "location": rel_path,
        "functions": functions,
        "types": types,
        "consts": consts,
        "error_codes": sorted(error_codes),
        "reexported_names": sorted(reexported_names),
        "reexports_interface": reexports_interface,
        "imported_names": sorted(imported_names),
        "has_any_error_code_handling": bool(_UNIERROR_OR_ERRCODE_USE_RE.search(no_comments)),
        "raw_code_no_comments": no_comments,
    }


def _make_finding(
    *,
    rule_id: str,
    family: str,
    severity: str,
    platform: str,
    location: str,
    line: int | None,
    symbol: str,
    message: str,
    recommendation: str,
    blocking: bool = True,
) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "family": family,
        "severity": severity,
        "blocking": blocking,
        "platform": platform,
        "location": redact_text(location),
        "line": line,
        "symbol": redact_text(symbol),
        "message": redact_text(message),
        "recommendation": redact_text(recommendation),
    }


def _audit_contract_parity(
    utssdk_dir: Path,
    resolved_root: Path,
    *,
    has_app_android: bool,
    has_app_harmony: bool,
    require_harmony: bool,
) -> tuple[dict[str, Any], list[dict[str, Any]], list[str]]:
    """Audit UP101 (missing exports) and UP102 (contract drift) across interface/android/harmony."""
    findings: list[dict[str, Any]] = []
    scanned_files: list[str] = []

    interface_path = utssdk_dir / "interface.uts"
    android_index_path = utssdk_dir / "app-android" / "index.uts"
    harmony_index_path = utssdk_dir / "app-harmony" / "index.uts"

    interface_parsed: dict[str, Any] | None = None
    android_parsed: dict[str, Any] | None = None
    harmony_parsed: dict[str, Any] | None = None

    if interface_path.is_file():
        rel = interface_path.resolve().relative_to(resolved_root).as_posix()
        scanned_files.append(rel)
        interface_parsed = _parse_uts_exports(_read_text_bounded(interface_path, resolved_root), rel_path=rel)

    if android_index_path.is_file():
        rel = android_index_path.resolve().relative_to(resolved_root).as_posix()
        scanned_files.append(rel)
        android_parsed = _parse_uts_exports(_read_text_bounded(android_index_path, resolved_root), rel_path=rel)
    elif has_app_android:
        findings.append(
            _make_finding(
                rule_id="UP101",
                family="UP1xx",
                severity="high",
                platform="android",
                location="utssdk/app-android/index.uts",
                line=None,
                symbol="index.uts",
                message="Android implementation entrypoint `app-android/index.uts` is missing.",
                recommendation="Create `utssdk/app-android/index.uts` implementing and exporting the declared UTS API surface.",
            )
        )

    if harmony_index_path.is_file():
        rel = harmony_index_path.resolve().relative_to(resolved_root).as_posix()
        scanned_files.append(rel)
        harmony_parsed = _parse_uts_exports(_read_text_bounded(harmony_index_path, resolved_root), rel_path=rel)
    elif has_app_harmony or require_harmony:
        findings.append(
            _make_finding(
                rule_id="UP101",
                family="UP1xx",
                severity="high",
                platform="harmony",
                location="utssdk/app-harmony/index.uts",
                line=None,
                symbol="index.uts",
                message=(
                    "HarmonyOS NEXT implementation entrypoint `app-harmony/index.uts` is missing"
                    + (" (required by --require-harmony)." if require_harmony and not has_app_harmony else ".")
                ),
                recommendation="Add `utssdk/app-harmony/index.uts` implementing and exporting every symbol declared in `interface.uts`.",
            )
        )

    # Also read sibling unierror.uts / *.uts under app-android and app-harmony to detect error-code references.
    def _collect_platform_code(platform_dir: Path) -> str:
        if not platform_dir.is_dir():
            return ""
        chunks: list[str] = []
        for uts_file in sorted(platform_dir.glob("*.uts")):
            if uts_file.is_file():
                rel = uts_file.resolve().relative_to(resolved_root).as_posix()
                if rel not in scanned_files:
                    scanned_files.append(rel)
                no_c, _ = _strip_comments_and_mask_strings(_read_text_bounded(uts_file, resolved_root))
                chunks.append(no_c)
        return "\n".join(chunks)

    android_all_code = _collect_platform_code(utssdk_dir / "app-android")
    harmony_all_code = _collect_platform_code(utssdk_dir / "app-harmony")

    missing_in_android: list[str] = []
    missing_in_harmony: list[str] = []
    contract_drifts: list[dict[str, Any]] = []

    def _has_symbol(parsed: dict[str, Any] | None, name: str, *, kind: str, all_code: str) -> bool:
        if parsed is None:
            return False
        if kind == "function":
            return name in parsed["functions"] or name in parsed["reexported_names"]
        if kind == "const":
            if name in parsed["consts"] or name in parsed["functions"] or name in parsed["reexported_names"]:
                return True
            if parsed["reexports_interface"]:
                return True
            return False
        # type / interface / enum
        if (
            name in parsed["types"]
            or name in parsed["reexported_names"]
            or parsed["reexports_interface"]
            or name in parsed["imported_names"]
            or re.search(rf"\b{re.escape(name)}\b", all_code) is not None
        ):
            return True
        return False

    # Check interface.uts declarations against Android and HarmonyOS implementations.
    if interface_parsed is not None:
        for fn_name, fn_info in sorted(interface_parsed["functions"].items()):
            if android_parsed is not None and not _has_symbol(android_parsed, fn_name, kind="function", all_code=android_all_code):
                missing_in_android.append(fn_name)
                findings.append(
                    _make_finding(
                        rule_id="UP101",
                        family="UP1xx",
                        severity="high",
                        platform="android",
                        location=android_parsed["location"],
                        line=None,
                        symbol=fn_name,
                        message=f"Exported function `{fn_name}` declared in `{interface_parsed['location']}` is missing in `app-android/index.uts`.",
                        recommendation=f"Export `{fn_name}` in `app-android/index.uts` matching the contract in `interface.uts`.",
                    )
                )
            if harmony_parsed is not None and not _has_symbol(harmony_parsed, fn_name, kind="function", all_code=harmony_all_code):
                missing_in_harmony.append(fn_name)
                findings.append(
                    _make_finding(
                        rule_id="UP101",
                        family="UP1xx",
                        severity="high",
                        platform="harmony",
                        location=harmony_parsed["location"],
                        line=None,
                        symbol=fn_name,
                        message=f"Exported function `{fn_name}` declared in `{interface_parsed['location']}` is missing in `app-harmony/index.uts`.",
                        recommendation=f"Export `{fn_name}` in `app-harmony/index.uts` matching the contract in `interface.uts`.",
                    )
                )

        for const_name, const_info in sorted(interface_parsed["consts"].items()):
            if android_parsed is not None and not _has_symbol(android_parsed, const_name, kind="const", all_code=android_all_code):
                missing_in_android.append(const_name)
                findings.append(
                    _make_finding(
                        rule_id="UP101",
                        family="UP1xx",
                        severity="high",
                        platform="android",
                        location=android_parsed["location"],
                        line=None,
                        symbol=const_name,
                        message=f"Exported constant/error-code `{const_name}` declared in `{interface_parsed['location']}` is not exported or re-exported by `app-android/index.uts`.",
                        recommendation=f"Re-export `{const_name}` (or `export * from '../interface.uts'`) in `app-android/index.uts`.",
                    )
                )
            if harmony_parsed is not None and not _has_symbol(harmony_parsed, const_name, kind="const", all_code=harmony_all_code):
                missing_in_harmony.append(const_name)
                findings.append(
                    _make_finding(
                        rule_id="UP101",
                        family="UP1xx",
                        severity="high",
                        platform="harmony",
                        location=harmony_parsed["location"],
                        line=None,
                        symbol=const_name,
                        message=f"Exported constant/error-code `{const_name}` declared in `{interface_parsed['location']}` is not exported or re-exported by `app-harmony/index.uts`.",
                        recommendation=f"Re-export `{const_name}` (or `export * from '../interface.uts'`) in `app-harmony/index.uts`.",
                    )
                )

        for type_name, type_info in sorted(interface_parsed["types"].items()):
            if android_parsed is not None and not _has_symbol(android_parsed, type_name, kind="type", all_code=android_all_code):
                missing_in_android.append(type_name)
                findings.append(
                    _make_finding(
                        rule_id="UP101",
                        family="UP1xx",
                        severity="high",
                        platform="android",
                        location=android_parsed["location"],
                        line=None,
                        symbol=type_name,
                        message=f"Exported {type_info['kind']} `{type_name}` declared in `{interface_parsed['location']}` is not imported, re-exported, or used by `app-android`.",
                        recommendation=f"Import or re-export `{type_name}` in `app-android/index.uts` so Android honors the shared UTS contract.",
                    )
                )
            if harmony_parsed is not None and not _has_symbol(harmony_parsed, type_name, kind="type", all_code=harmony_all_code):
                missing_in_harmony.append(type_name)
                findings.append(
                    _make_finding(
                        rule_id="UP101",
                        family="UP1xx",
                        severity="high",
                        platform="harmony",
                        location=harmony_parsed["location"],
                        line=None,
                        symbol=type_name,
                        message=f"Exported {type_info['kind']} `{type_name}` declared in `{interface_parsed['location']}` is not imported, re-exported, or used by `app-harmony`.",
                        recommendation=f"Import or re-export `{type_name}` in `app-harmony/index.uts` so HarmonyOS honors the shared UTS contract.",
                    )
                )

    # Check direct Android <-> HarmonyOS exported function symmetry & UP102 contract parity.
    if android_parsed is not None and harmony_parsed is not None:
        android_fns = android_parsed["functions"]
        harmony_fns = harmony_parsed["functions"]
        declared_fn_names = set(interface_parsed["functions"]) if interface_parsed else set()

        for fn_name in sorted(set(android_fns) - set(harmony_fns)):
            if fn_name in declared_fn_names:
                continue  # Already reported against interface.uts
            missing_in_harmony.append(fn_name)
            findings.append(
                _make_finding(
                    rule_id="UP101",
                    family="UP1xx",
                    severity="high",
                    platform="harmony",
                    location=harmony_parsed["location"],
                    line=None,
                    symbol=fn_name,
                    message=f"Exported function `{fn_name}` exists in `app-android/index.uts` but is missing in `app-harmony/index.uts`.",
                    recommendation=f"Implement and export `{fn_name}` in `app-harmony/index.uts` with matching signature and error handling.",
                )
            )
        for fn_name in sorted(set(harmony_fns) - set(android_fns)):
            if fn_name in declared_fn_names:
                continue
            missing_in_android.append(fn_name)
            findings.append(
                _make_finding(
                    rule_id="UP101",
                    family="UP1xx",
                    severity="high",
                    platform="android",
                    location=android_parsed["location"],
                    line=None,
                    symbol=fn_name,
                    message=f"Exported function `{fn_name}` exists in `app-harmony/index.uts` but is missing in `app-android/index.uts`.",
                    recommendation=f"Implement and export `{fn_name}` in `app-android/index.uts` with matching signature and error handling.",
                )
            )

        # UP102: compare every shared exported function's async/Promise return, required params, and error-code handling.
        for fn_name in sorted(set(android_fns) & set(harmony_fns)):
            a_fn = android_fns[fn_name]
            h_fn = harmony_fns[fn_name]

            if a_fn["returns_promise"] != h_fn["returns_promise"]:
                a_mode = "async/Promise" if a_fn["returns_promise"] else "sync"
                h_mode = "async/Promise" if h_fn["returns_promise"] else "sync"
                contract_drifts.append({
                    "symbol": fn_name,
                    "drift_kind": "async_sync_mismatch",
                    "android": a_mode,
                    "harmony": h_mode,
                })
                findings.append(
                    _make_finding(
                        rule_id="UP102",
                        family="UP1xx",
                        severity="high",
                        platform="dual",
                        location=h_fn["location"],
                        line=h_fn["line"],
                        symbol=fn_name,
                        message=(
                            f"Contract drift on `{fn_name}`: Android returns `{a_mode}` while "
                            f"HarmonyOS returns `{h_mode}`."
                        ),
                        recommendation=(
                            f"Align `{fn_name}` return contract across `app-android/index.uts` and "
                            "`app-harmony/index.uts` (both async/Promise or both synchronous)."
                        ),
                    )
                )

            if a_fn["required_params"] != h_fn["required_params"]:
                contract_drifts.append({
                    "symbol": fn_name,
                    "drift_kind": "required_param_count_mismatch",
                    "android_required": a_fn["required_params"],
                    "harmony_required": h_fn["required_params"],
                })
                findings.append(
                    _make_finding(
                        rule_id="UP102",
                        family="UP1xx",
                        severity="high",
                        platform="dual",
                        location=h_fn["location"],
                        line=h_fn["line"],
                        symbol=fn_name,
                        message=(
                            f"Parameter contract drift on `{fn_name}`: Android requires {a_fn['required_params']} "
                            f"argument(s) while HarmonyOS requires {h_fn['required_params']}."
                        ),
                        recommendation=(
                            f"Match required parameter arity of `{fn_name}` across `interface.uts`, "
                            "`app-android/index.uts`, and `app-harmony/index.uts`."
                        ),
                    )
                )

            if a_fn["has_error_code_handling"] != h_fn["has_error_code_handling"]:
                missing_side = "harmony" if a_fn["has_error_code_handling"] else "android"
                loc = h_fn["location"] if missing_side == "harmony" else a_fn["location"]
                ln = h_fn["line"] if missing_side == "harmony" else a_fn["line"]
                contract_drifts.append({
                    "symbol": fn_name,
                    "drift_kind": "error_code_handling_drift",
                    "missing_on": missing_side,
                })
                findings.append(
                    _make_finding(
                        rule_id="UP102",
                        family="UP1xx",
                        severity="high",
                        platform=missing_side,
                        location=loc,
                        line=ln,
                        symbol=fn_name,
                        message=(
                            f"Error-code handling drift on `{fn_name}`: the sibling platform emits structured "
                            f"error codes / UniError failures, but `{missing_side}` omits error-code handling."
                        ),
                        recommendation=(
                            f"Emit matching structured error codes (`UniError` / `ERR_*`) inside `{fn_name}` "
                            f"on `{missing_side}`."
                        ),
                    )
                )

        # Also check interface.uts declared function contracts against Android & HarmonyOS individually.
        if interface_parsed is not None:
            for fn_name, iface_fn in sorted(interface_parsed["functions"].items()):
                for side, parsed_side in (("android", android_parsed), ("harmony", harmony_parsed)):
                    if parsed_side is None or fn_name not in parsed_side["functions"]:
                        continue
                    impl_fn = parsed_side["functions"][fn_name]
                    if iface_fn["returns_promise"] != impl_fn["returns_promise"]:
                        already = any(
                            d["symbol"] == fn_name and d["drift_kind"] == "async_sync_mismatch"
                            for d in contract_drifts
                        )
                        if not already:
                            i_mode = "async/Promise" if iface_fn["returns_promise"] else "sync"
                            s_mode = "async/Promise" if impl_fn["returns_promise"] else "sync"
                            contract_drifts.append({
                                "symbol": fn_name,
                                "drift_kind": "interface_async_sync_mismatch",
                                "platform": side,
                                "interface": i_mode,
                                "implementation": s_mode,
                            })
                            findings.append(
                                _make_finding(
                                    rule_id="UP102",
                                    family="UP1xx",
                                    severity="high",
                                    platform=side,
                                    location=impl_fn["location"],
                                    line=impl_fn["line"],
                                    symbol=fn_name,
                                    message=(
                                        f"Contract drift on `{fn_name}`: `interface.uts` declares `{i_mode}` "
                                        f"but `{side}` implements `{s_mode}`."
                                    ),
                                    recommendation=f"Update `{fn_name}` in `{impl_fn['location']}` to match `{i_mode}`.",
                                )
                            )
                    if iface_fn["required_params"] != impl_fn["required_params"]:
                        already = any(
                            d["symbol"] == fn_name and d["drift_kind"] == "required_param_count_mismatch"
                            for d in contract_drifts
                        )
                        if not already:
                            contract_drifts.append({
                                "symbol": fn_name,
                                "drift_kind": "interface_required_param_mismatch",
                                "platform": side,
                                "interface_required": iface_fn["required_params"],
                                "implementation_required": impl_fn["required_params"],
                            })
                            findings.append(
                                _make_finding(
                                    rule_id="UP102",
                                    family="UP1xx",
                                    severity="high",
                                    platform=side,
                                    location=impl_fn["location"],
                                    line=impl_fn["line"],
                                    symbol=fn_name,
                                    message=(
                                        f"Parameter count drift on `{fn_name}`: `interface.uts` requires "
                                        f"{iface_fn['required_params']} arg(s), but `{side}` requires {impl_fn['required_params']}."
                                    ),
                                    recommendation=f"Align `{fn_name}` parameters in `{impl_fn['location']}` with `interface.uts`.",
                                )
                            )

    contract_summary = {
        "has_interface_uts": interface_parsed is not None,
        "has_android_index": android_parsed is not None,
        "has_harmony_index": harmony_parsed is not None,
        "interface_symbols": {
            "functions": sorted(interface_parsed["functions"]) if interface_parsed else [],
            "types": sorted(interface_parsed["types"]) if interface_parsed else [],
            "consts": sorted(interface_parsed["consts"]) if interface_parsed else [],
            "error_codes": interface_parsed["error_codes"] if interface_parsed else [],
        },
        "android_exports": {
            "functions": sorted(android_parsed["functions"]) if android_parsed else [],
            "types": sorted(android_parsed["types"]) if android_parsed else [],
            "consts": sorted(android_parsed["consts"]) if android_parsed else [],
        },
        "harmony_exports": {
            "functions": sorted(harmony_parsed["functions"]) if harmony_parsed else [],
            "types": sorted(harmony_parsed["types"]) if harmony_parsed else [],
            "consts": sorted(harmony_parsed["consts"]) if harmony_parsed else [],
        },
        "missing_in_android": sorted(set(missing_in_android)),
        "missing_in_harmony": sorted(set(missing_in_harmony)),
        "contract_drifts": contract_drifts,
    }
    return contract_summary, findings, scanned_files


def _extract_android_permissions(
    utssdk_dir: Path,
    resolved_root: Path,
) -> tuple[list[dict[str, str]], list[str]]:
    """Extract Android permissions from app-android/AndroidManifest.xml and app-android/config.json."""
    android_dir = utssdk_dir / "app-android"
    perms: list[dict[str, str]] = []
    seen: set[str] = set()
    scanned: list[str] = []

    manifest_path = android_dir / "AndroidManifest.xml"
    if manifest_path.is_file():
        rel = manifest_path.resolve().relative_to(resolved_root).as_posix()
        scanned.append(rel)
        raw = _read_bytes_bounded(manifest_path, resolved_root, max_bytes=MAX_UTS_FILE_BYTES)
        parsed = parse_android_manifest(raw)
        for perm in parsed.get("permissions", []):
            if perm not in seen:
                seen.add(perm)
                perms.append({"name": perm, "source": rel})

    config_path = android_dir / "config.json"
    if config_path.is_file():
        rel = config_path.resolve().relative_to(resolved_root).as_posix()
        scanned.append(rel)
        text = _read_text_bounded(config_path, resolved_root)
        cfg = _parse_json5_object(text, label=rel)
        raw_candidates: list[str] = []

        def _collect_perm_strings(node: Any) -> None:
            if isinstance(node, str):
                for m in _ANDROID_PERM_RE.findall(node):
                    raw_candidates.append(m)
            elif isinstance(node, list):
                for item in node:
                    _collect_perm_strings(item)
            elif isinstance(node, dict):
                for key, val in node.items():
                    if key.lower() in ("permissions", "uses-permission", "usespermissions", "android", "distribute"):
                        _collect_perm_strings(val)

        _collect_perm_strings(cfg)
        for perm in raw_candidates:
            if perm not in seen:
                seen.add(perm)
                perms.append({"name": perm, "source": rel})

    return perms, scanned


def _extract_harmony_permissions(
    utssdk_dir: Path,
    resolved_root: Path,
) -> tuple[list[dict[str, Any]], str | None, list[str]]:
    """Extract HarmonyOS requestPermissions from app-harmony/module.json5 (or src/main/module.json5)."""
    harmony_dir = utssdk_dir / "app-harmony"
    scanned: list[str] = []
    candidates = [
        harmony_dir / "module.json5",
        harmony_dir / "src" / "main" / "module.json5",
        harmony_dir / "config.json",
    ]
    module_path: Path | None = None
    for cand in candidates:
        if cand.is_file():
            module_path = cand
            break

    if module_path is None:
        return [], None, scanned

    rel = module_path.resolve().relative_to(resolved_root).as_posix()
    scanned.append(rel)
    text = _read_text_bounded(module_path, resolved_root)
    data = _parse_json5_object(text, label=rel)

    module_obj = data.get("module") if isinstance(data.get("module"), dict) else data
    req_list = module_obj.get("requestPermissions")
    if not isinstance(req_list, list):
        req_list = []

    entries: list[dict[str, Any]] = []
    for item in req_list:
        if isinstance(item, str) and item.strip():
            entries.append({"name": item.strip(), "reason": None, "usedScene": None, "source": rel})
        elif isinstance(item, dict):
            name = item.get("name")
            if isinstance(name, str) and name.strip():
                entries.append({
                    "name": name.strip(),
                    "reason": item.get("reason"),
                    "usedScene": item.get("usedScene"),
                    "source": rel,
                })
    return entries, rel, scanned


def _audit_permission_symmetry(
    utssdk_dir: Path,
    resolved_root: Path,
    *,
    has_app_harmony: bool,
    require_harmony: bool,
) -> tuple[dict[str, Any], list[dict[str, Any]], list[str]]:
    """Audit UP201 (Android <-> HarmonyOS sensitive permission symmetry) & UP202 (user_grant metadata)."""
    findings: list[dict[str, Any]] = []
    android_perms, android_scanned = _extract_android_permissions(utssdk_dir, resolved_root)
    harmony_entries, harmony_src, harmony_scanned = _extract_harmony_permissions(utssdk_dir, resolved_root)
    scanned = [*android_scanned, *harmony_scanned]

    android_set = {p["name"] for p in android_perms}
    harmony_set = {e["name"] for e in harmony_entries}

    capability_matrix: list[dict[str, Any]] = []
    missing_in_harmony: list[dict[str, Any]] = []
    missing_in_android: list[dict[str, Any]] = []
    incomplete_user_grant: list[dict[str, Any]] = []

    check_symmetry = has_app_harmony or require_harmony

    for group_id, spec in sorted(PERMISSION_CAPABILITY_GROUPS.items()):
        matched_android = sorted(android_set & spec["android"])
        matched_harmony = sorted(harmony_set & spec["harmony"])
        if not matched_android and not matched_harmony:
            continue

        symmetric = bool(matched_android and matched_harmony)
        capability_matrix.append({
            "capability": group_id,
            "label": spec["label"],
            "android_permissions": matched_android,
            "harmony_permissions": matched_harmony,
            "symmetric": symmetric,
        })

        if check_symmetry and matched_android and not matched_harmony:
            expected_h = list(spec["recommended_harmony"])
            missing_in_harmony.append({
                "capability": group_id,
                "android_permissions": matched_android,
                "expected_harmony": expected_h,
            })
            findings.append(
                _make_finding(
                    rule_id="UP201",
                    family="UP2xx",
                    severity="high",
                    platform="harmony",
                    location=harmony_src or "utssdk/app-harmony/module.json5",
                    line=None,
                    symbol=", ".join(matched_android),
                    message=(
                        f"Permission asymmetry ({spec['label']}): Android declares {', '.join(matched_android)}, "
                        f"but HarmonyOS `module.json5` lacks a mapped permission ({', '.join(expected_h)})."
                    ),
                    recommendation=(
                        f"Add `{expected_h[0]}` to `module.requestPermissions` in `app-harmony/module.json5` "
                        "(including `reason` and `usedScene` if user_grant)."
                    ),
                )
            )

        if check_symmetry and matched_harmony and not matched_android:
            expected_a = list(spec["recommended_android"])
            missing_in_android.append({
                "capability": group_id,
                "harmony_permissions": matched_harmony,
                "expected_android": expected_a,
            })
            findings.append(
                _make_finding(
                    rule_id="UP201",
                    family="UP2xx",
                    severity="high",
                    platform="android",
                    location="utssdk/app-android/AndroidManifest.xml",
                    line=None,
                    symbol=", ".join(matched_harmony),
                    message=(
                        f"Permission asymmetry ({spec['label']}): HarmonyOS declares {', '.join(matched_harmony)}, "
                        f"but Android `AndroidManifest.xml` / `config.json` lacks a mapped permission ({', '.join(expected_a)})."
                    ),
                    recommendation=(
                        f"Declare `<uses-permission android:name=\"{expected_a[0]}\" />` in `app-android/AndroidManifest.xml` "
                        "or `app-android/config.json` (or remove unused HarmonyOS permission)."
                    ),
                )
            )

    # UP202: Validate HarmonyOS user_grant permissions have non-empty `reason` and valid `usedScene`.
    for entry in harmony_entries:
        perm_name = entry["name"]
        if perm_name not in HARMONY_USER_GRANT_PERMISSIONS:
            continue
        missing_fields: list[str] = []
        reason = entry.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            missing_fields.append("reason")
        used_scene = entry.get("usedScene")
        if not isinstance(used_scene, dict):
            missing_fields.append("usedScene")
        else:
            abilities = used_scene.get("abilities")
            when = used_scene.get("when")
            if not isinstance(abilities, list) or not any(isinstance(a, str) and a.strip() for a in abilities):
                missing_fields.append("usedScene.abilities")
            if not isinstance(when, str) or when.strip() not in ("inuse", "always"):
                missing_fields.append("usedScene.when")
        if missing_fields:
            incomplete_user_grant.append({
                "permission": perm_name,
                "missing_fields": missing_fields,
                "source": entry["source"],
            })
            findings.append(
                _make_finding(
                    rule_id="UP202",
                    family="UP2xx",
                    severity="high",
                    platform="harmony",
                    location=entry["source"],
                    line=None,
                    symbol=perm_name,
                    message=(
                        f"HarmonyOS `user_grant` permission `{perm_name}` is missing store-mandatory metadata: "
                        f"{', '.join(missing_fields)}."
                    ),
                    recommendation=(
                        f"Add non-empty `reason` (e.g. `$string:...`) and `usedScene` "
                        '(`{"abilities": ["EntryAbility"], "when": "inuse"}`) to '
                        f"`{perm_name}` in `app-harmony/module.json5`."
                    ),
                )
            )

    summary = {
        "android_permissions": sorted(android_set),
        "harmony_permissions": [
            {
                "name": e["name"],
                "has_reason": isinstance(e.get("reason"), str) and bool(e["reason"].strip()),
                "has_used_scene": isinstance(e.get("usedScene"), dict),
            }
            for e in harmony_entries
        ],
        "harmony_manifest": harmony_src,
        "capability_matrix": capability_matrix,
        "missing_in_harmony": missing_in_harmony,
        "missing_in_android": missing_in_android,
        "incomplete_user_grant": incomplete_user_grant,
    }
    return summary, findings, scanned


def _infer_abi_from_path(entry_path: str) -> str | None:
    parts = [p for p in entry_path.replace("\\", "/").split("/") if p]
    for seg in reversed(parts[:-1]):
        if seg in KNOWN_NATIVE_ABIS:
            return seg
    return None


def _scan_android_native_libs(
    utssdk_dir: Path,
    resolved_root: Path,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Scan app-android/libs/*.aar and **/*.so for ELF64 16KB compliance (UP301)."""
    libs_dir = utssdk_dir / "app-android" / "libs"
    libraries: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    scanned: list[str] = []

    if not libs_dir.is_dir():
        return libraries, findings, scanned

    candidates = sorted(p for p in libs_dir.rglob("*") if p.is_file())
    if len(candidates) > MAX_NATIVE_FILES:
        raise Aar2UtsError(
            E_ARGUMENT,
            f"Android libs directory contains more than {MAX_NATIVE_FILES} files.",
        )

    for candidate in candidates:
        real = _ensure_safe_inside_root(candidate, resolved_root)
        rel = real.relative_to(resolved_root).as_posix()
        suffix = real.suffix.lower()

        if suffix == ".aar":
            scanned.append(rel)
            raw = _read_bytes_bounded(real, resolved_root)
            try:
                with ZipFile(io.BytesIO(raw)) as zf:
                    entries = _validate_archive_entries(zf, rel)
                    for entry in sorted(e for e in entries if e.lower().endswith(".so")):
                        info = zf.getinfo(entry)
                        if info.file_size > MAX_ELF_BYTES:
                            raise Aar2UtsError(E_ARCHIVE, redact_text(f"Native .so exceeds max size in {rel}: {entry}"))
                        so_bytes = zf.read(entry)
                        abi = _infer_abi_from_path(entry)
                        elf = inspect_elf_for_upgrade(so_bytes, entry_name=f"{rel}!/{entry}", expected_abi=abi)
                        rec = {
                            "container": rel,
                            "entry": entry,
                            "abi": abi or elf.get("detected_abi") or "unknown",
                            "detected_abi": elf.get("detected_abi"),
                            "elf_class": elf.get("elf_class"),
                            "min_p_align": elf.get("min_p_align"),
                            "min_p_align_hex": elf.get("min_p_align_hex"),
                            "aligned_16k": elf.get("aligned_16k"),
                            "status": elf.get("status"),
                            "sha256": elf.get("sha256"),
                        }
                        libraries.append(rec)
                        if elf["status"] == "invalid_elf":
                            findings.append(
                                _make_finding(
                                    rule_id="UP301",
                                    family="UP3xx",
                                    severity="high",
                                    platform="android",
                                    location=f"{rel}!/{entry}",
                                    line=None,
                                    symbol=entry.rsplit("/", 1)[-1],
                                    message=f"Invalid ELF binary inside Android AAR `{rel}` ({entry}): {elf.get('error', 'parse error')}.",
                                    recommendation="Rebuild the native library with a valid Android NDK toolchain supporting 16 KB ELF64 page alignment.",
                                )
                            )
                        elif elf["elf_class"] == 64 and not elf["aligned_16k"]:
                            align_hex = elf.get("min_p_align_hex") or "unknown"
                            findings.append(
                                _make_finding(
                                    rule_id="UP301",
                                    family="UP3xx",
                                    severity="high",
                                    platform="android",
                                    location=f"{rel}!/{entry}",
                                    line=None,
                                    symbol=f"{rec['abi']}/{entry.rsplit('/', 1)[-1]}",
                                    message=(
                                        f"Android 64-bit native library `{entry}` in `{rel}` fails 16 KB page alignment "
                                        f"(min PT_LOAD p_align={align_hex}, required >= {hex(PAGE_16K)})."
                                    ),
                                    recommendation=(
                                        "Rebuild this Android AAR/native library with NDK r27+ (`-Wl,-z,max-page-size=16384`) "
                                        "so all 64-bit PT_LOAD segments are 16 KB aligned and congruent."
                                    ),
                                )
                            )
            except (BadZipFile, zlib.error, EOFError) as exc:
                raise Aar2UtsError(
                    E_ARCHIVE,
                    redact_text(f"Corrupt Android .aar archive `{rel}`: {exc}"),
                    path=redact_text(rel),
                ) from exc

        elif suffix == ".so":
            scanned.append(rel)
            so_bytes = _read_bytes_bounded(real, resolved_root, max_bytes=MAX_ELF_BYTES)
            abi = _infer_abi_from_path(rel)
            elf = inspect_elf_for_upgrade(so_bytes, entry_name=rel, expected_abi=abi)
            rec = {
                "container": None,
                "entry": rel,
                "abi": abi or elf.get("detected_abi") or "unknown",
                "detected_abi": elf.get("detected_abi"),
                "elf_class": elf.get("elf_class"),
                "min_p_align": elf.get("min_p_align"),
                "min_p_align_hex": elf.get("min_p_align_hex"),
                "aligned_16k": elf.get("aligned_16k"),
                "status": elf.get("status"),
                "sha256": elf.get("sha256"),
            }
            libraries.append(rec)
            if elf["status"] == "invalid_elf":
                findings.append(
                    _make_finding(
                        rule_id="UP301",
                        family="UP3xx",
                        severity="high",
                        platform="android",
                        location=rel,
                        line=None,
                        symbol=real.name,
                        message=f"Invalid ELF binary in Android libs `{rel}`: {elf.get('error', 'parse error')}.",
                        recommendation="Replace with a valid 16 KB aligned ELF64 `.so` binary.",
                    )
                )
            elif elf["elf_class"] == 64 and not elf["aligned_16k"]:
                align_hex = elf.get("min_p_align_hex") or "unknown"
                findings.append(
                    _make_finding(
                        rule_id="UP301",
                        family="UP3xx",
                        severity="high",
                        platform="android",
                        location=rel,
                        line=None,
                        symbol=f"{rec['abi']}/{real.name}",
                        message=(
                            f"Android 64-bit native library `{rel}` fails 16 KB page alignment "
                            f"(min PT_LOAD p_align={align_hex}, required >= {hex(PAGE_16K)})."
                        ),
                        recommendation="Rebuild with Android NDK r27+ (`-Wl,-z,max-page-size=16384`).",
                    )
                )

    return libraries, findings, scanned


def _validate_safe_member_path(name: str, archive_label: str) -> str:
    norm = name.replace("\\", "/")
    if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
        raise Aar2UtsError(E_ARCHIVE, redact_text(f"Unsafe absolute archive path in {archive_label}: {name}"))
    parts = [p for p in norm.split("/") if p]
    if ".." in parts:
        raise Aar2UtsError(E_ARCHIVE, redact_text(f"Unsafe path traversal entry in {archive_label}: {name}"))
    return norm


def _extract_so_from_har(raw: bytes, rel_path: str) -> list[tuple[str, bytes]]:
    """Extract (entry_name, bytes) for every .so inside a HarmonyOS .har (ZIP or TAR/TGZ)."""
    so_entries: list[tuple[str, bytes]] = []

    # Try ZIP first if magic matches PK.
    if raw[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        try:
            with ZipFile(io.BytesIO(raw)) as zf:
                entries = _validate_archive_entries(zf, rel_path)
                for entry in sorted(e for e in entries if e.lower().endswith(".so")):
                    info = zf.getinfo(entry)
                    if info.file_size > MAX_ELF_BYTES:
                        raise Aar2UtsError(E_ARCHIVE, redact_text(f"Native .so exceeds max size in {rel_path}: {entry}"))
                    so_entries.append((entry, zf.read(entry)))
            return so_entries
        except (BadZipFile, zlib.error, EOFError) as exc:
            raise Aar2UtsError(
                E_ARCHIVE,
                redact_text(f"Corrupt ZIP-format HarmonyOS .har `{rel_path}`: {exc}"),
                path=redact_text(rel_path),
            ) from exc

    # Otherwise try TAR / TAR.GZ (standard OHPM .har package format).
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as tf:
            members = tf.getmembers()
            if len(members) > MAX_HAR_MEMBERS:
                raise Aar2UtsError(
                    E_ARCHIVE,
                    redact_text(f"HarmonyOS .har `{rel_path}` exceeds max member count ({MAX_HAR_MEMBERS})."),
                )
            total_size = 0
            for member in sorted(members, key=lambda m: m.name):
                norm = _validate_safe_member_path(member.name, rel_path)
                if member.issym() or member.islnk():
                    raise Aar2UtsError(
                        E_ARCHIVE,
                        redact_text(f"Refusing symlink/hardlink entry inside HarmonyOS .har `{rel_path}`: {norm}"),
                    )
                if not member.isfile():
                    continue
                total_size += member.size
                if total_size > MAX_HAR_TOTAL_UNCOMPRESSED:
                    raise Aar2UtsError(
                        E_ARCHIVE,
                        redact_text(f"HarmonyOS .har `{rel_path}` exceeds max uncompressed size."),
                    )
                if norm.lower().endswith(".so"):
                    if member.size > MAX_ELF_BYTES:
                        raise Aar2UtsError(E_ARCHIVE, redact_text(f"Native .so exceeds max size in {rel_path}: {norm}"))
                    extracted = tf.extractfile(member)
                    if extracted is not None:
                        so_entries.append((norm, extracted.read()))
        return so_entries
    except (tarfile.TarError, EOFError, zlib.error, OSError) as exc:
        raise Aar2UtsError(
            E_ARCHIVE,
            redact_text(f"Corrupt or unsupported HarmonyOS .har archive `{rel_path}`: {exc}"),
            path=redact_text(rel_path),
        ) from exc


def _scan_harmony_native_libs(
    utssdk_dir: Path,
    resolved_root: Path,
    *,
    android_libraries: list[dict[str, Any]],
    has_app_harmony: bool,
    require_harmony: bool,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Audit app-harmony/libs/*.har and **/*.so for arm64-v8a presence, legacy ABIs, and Android parity (UP302)."""
    libs_dir = utssdk_dir / "app-harmony" / "libs"
    libraries: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    scanned: list[str] = []

    if libs_dir.is_dir():
        candidates = sorted(p for p in libs_dir.rglob("*") if p.is_file())
        if len(candidates) > MAX_NATIVE_FILES:
            raise Aar2UtsError(
                E_ARGUMENT,
                f"HarmonyOS libs directory contains more than {MAX_NATIVE_FILES} files.",
            )
        for candidate in candidates:
            real = _ensure_safe_inside_root(candidate, resolved_root)
            rel = real.relative_to(resolved_root).as_posix()
            suffix = real.suffix.lower()

            if suffix == ".har":
                scanned.append(rel)
                raw = _read_bytes_bounded(real, resolved_root)
                for entry, so_bytes in _extract_so_from_har(raw, rel):
                    abi = _infer_abi_from_path(entry)
                    elf = inspect_elf_for_upgrade(so_bytes, entry_name=f"{rel}!/{entry}", expected_abi=abi)
                    libraries.append({
                        "container": rel,
                        "entry": entry,
                        "abi": abi or elf.get("detected_abi") or "unknown",
                        "detected_abi": elf.get("detected_abi"),
                        "abi_match": elf.get("abi_match"),
                        "elf_class": elf.get("elf_class"),
                        "status": elf.get("status"),
                        "sha256": elf.get("sha256"),
                    })
            elif suffix == ".so":
                scanned.append(rel)
                so_bytes = _read_bytes_bounded(real, resolved_root, max_bytes=MAX_ELF_BYTES)
                abi = _infer_abi_from_path(rel)
                elf = inspect_elf_for_upgrade(so_bytes, entry_name=rel, expected_abi=abi)
                libraries.append({
                    "container": None,
                    "entry": rel,
                    "abi": abi or elf.get("detected_abi") or "unknown",
                    "detected_abi": elf.get("detected_abi"),
                    "abi_match": elf.get("abi_match"),
                    "elf_class": elf.get("elf_class"),
                    "status": elf.get("status"),
                    "sha256": elf.get("sha256"),
                })

    # Inspect each HarmonyOS native .so for invalid ELF, ABI mismatch, or legacy/bloated ABIs.
    harmony_arm64_valid = 0
    for lib in libraries:
        loc = f"{lib['container']}!/{lib['entry']}" if lib["container"] else lib["entry"]
        lib_name = lib["entry"].rsplit("/", 1)[-1]
        if lib["status"] == "invalid_elf":
            findings.append(
                _make_finding(
                    rule_id="UP302",
                    family="UP3xx",
                    severity="high",
                    platform="harmony",
                    location=loc,
                    line=None,
                    symbol=lib_name,
                    message=f"Invalid ELF binary in HarmonyOS native libs (`{loc}`).",
                    recommendation="Rebuild the HarmonyOS NAPI/native `.so` for `arm64-v8a` using the HarmonyOS NEXT NDK.",
                )
            )
            continue

        abi = lib["abi"]
        detected = lib["detected_abi"]
        if abi in LEGACY_HARMONY_ABIS or (detected in LEGACY_HARMONY_ABIS and abi not in SUPPORTED_HARMONY_ABIS):
            findings.append(
                _make_finding(
                    rule_id="UP302",
                    family="UP3xx",
                    severity="high",
                    platform="harmony",
                    location=loc,
                    line=None,
                    symbol=f"{abi}/{lib_name}",
                    message=(
                        f"Unsupported or bloated legacy ABI `{abi}` (`detected={detected}`) bundled in "
                        f"HarmonyOS native libs (`{loc}`)."
                    ),
                    recommendation=(
                        "Ship `arm64-v8a` native binaries for HarmonyOS NEXT production `.har` packages and "
                        "strip legacy `armeabi`, `armeabi-v7a`, `x86`, and `x86_64` artifacts."
                    ),
                )
            )
        elif lib.get("abi_match") is False:
            findings.append(
                _make_finding(
                    rule_id="UP302",
                    family="UP3xx",
                    severity="high",
                    platform="harmony",
                    location=loc,
                    line=None,
                    symbol=f"{abi}/{lib_name}",
                    message=(
                        f"HarmonyOS native library ABI mismatch at `{loc}`: path claims `{abi}`, "
                        f"but ELF header reports `{detected}`."
                    ),
                    recommendation="Place the compiled `arm64-v8a` binary under `libs/arm64-v8a/`.",
                )
            )
        elif abi == "arm64-v8a" and detected == "arm64-v8a":
            harmony_arm64_valid += 1

    android_arm64_libs = [
        lib for lib in android_libraries if lib["abi"] == "arm64-v8a" or lib["detected_abi"] == "arm64-v8a"
    ]

    if libraries and harmony_arm64_valid == 0:
        findings.append(
            _make_finding(
                rule_id="UP302",
                family="UP3xx",
                severity="high",
                platform="harmony",
                location="utssdk/app-harmony/libs",
                line=None,
                symbol="arm64-v8a",
                message=(
                    f"HarmonyOS native libs contain {len(libraries)} `.so` file(s) but zero valid `arm64-v8a` binaries."
                ),
                recommendation="Compile and bundle `libs/arm64-v8a/*.so` inside the HarmonyOS `.har` or `app-harmony/libs/arm64-v8a/`.",
            )
        )
    elif (has_app_harmony or require_harmony) and android_arm64_libs and harmony_arm64_valid == 0:
        sample_names = ", ".join(sorted({lib["entry"].rsplit("/", 1)[-1] for lib in android_arm64_libs}))
        findings.append(
            _make_finding(
                rule_id="UP302",
                family="UP3xx",
                severity="high",
                platform="harmony",
                location="utssdk/app-harmony/libs",
                line=None,
                symbol=sample_names,
                message=(
                    f"Native ABI parity gap: Android ships {len(android_arm64_libs)} `arm64-v8a` native `.so` "
                    f"library(ies) ({sample_names}), but HarmonyOS `app-harmony/libs/` has zero `arm64-v8a` binaries."
                ),
                recommendation=(
                    "Provide a matching `arm64-v8a` HarmonyOS NAPI `.so` inside `app-harmony/libs/*.har` "
                    "or `app-harmony/libs/arm64-v8a/`."
                ),
            )
        )

    return libraries, findings, scanned


def _md_cell(value: Any) -> str:
    return str(value).replace("\r", " ").replace("\n", " ").replace("|", "\\|").replace("`", "'")


def _esc(value: Any) -> str:
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=True)
    return html.escape(redact_text(text), quote=True)


def render_uts_parity_text(report: dict[str, Any]) -> str:
    """Render concise redacted terminal text summary for `uts-parity --format text`."""
    verdict = "PASS" if report["status"] == "pass" else "FAIL"
    inp = report["inputs"]
    summary = report["summary"]
    cp = report["contract_parity"]
    ps = report["permission_symmetry"]
    na = report["native_abi_audit"]

    lines: list[str] = [
        f"aar2uts {report['tool_version']} | uni-app x Dual-Platform UTS Parity Gate (Android <-> HarmonyOS NEXT)",
        f"Verdict:     {verdict} (status={report['status']}, exit_code={report['exit_code']}, require_harmony={str(report['require_harmony']).lower()})",
        f"Plugin:      {inp['plugin_dir_name']} (layout={inp['layout']}, interface.uts={inp['has_interface_uts']}, app-android={inp['has_app_android']}, app-harmony={inp['has_app_harmony']})",
        (
            f"Contracts:   interface_fns={len(cp['interface_symbols']['functions'])}, "
            f"android_fns={len(cp['android_exports']['functions'])}, "
            f"harmony_fns={len(cp['harmony_exports']['functions'])}, "
            f"drifts={len(cp['contract_drifts'])}"
        ),
        (
            f"Permissions: android={len(ps['android_permissions'])}, harmony={len(ps['harmony_permissions'])}, "
            f"missing_harmony={len(ps['missing_in_harmony'])}, missing_android={len(ps['missing_in_android'])}, "
            f"incomplete_user_grant={len(ps['incomplete_user_grant'])}"
        ),
        (
            f"Native ABI:  android_16k={na['android_status']} (arm64={na['android_arm64_count']}), "
            f"harmony_abi={na['harmony_status']} (arm64={na['harmony_arm64_count']}, "
            f"legacy_abis={','.join(na['legacy_harmony_abis']) or 'none'})"
        ),
        (
            f"Summary:     total={summary['total_findings']}, blocking={summary['blocking_count']} "
            f"(UP101={summary['by_rule']['UP101']}, UP102={summary['by_rule']['UP102']}, "
            f"UP201={summary['by_rule']['UP201']}, UP202={summary['by_rule']['UP202']}, "
            f"UP301={summary['by_rule']['UP301']}, UP302={summary['by_rule']['UP302']})"
        ),
    ]

    if report["findings"]:
        lines.append("")
        lines.append("Findings:")
        for item in report["findings"]:
            loc = f"{item['location']}:{item['line']}" if item["line"] is not None else item["location"]
            lines.append(
                f"  [{item['rule_id']}][{item['severity'].upper()}][{item['platform']}] {loc} ({item['symbol']}): {item['message']}"
            )
    else:
        lines.append("")
        lines.append("Findings: none (0 UP1xx/UP2xx/UP3xx dual-platform parity issues detected).")

    if report["artifacts"]["emitted"]:
        lines.append("")
        lines.append(f"Reports Emitted ({len(report['artifacts']['files'])} files):")
        for fpath in report["artifacts"]["files"]:
            lines.append(f"  - {fpath}")

    lines.append("")
    lines.append(
        "Boundary: Offline static parity gate only (Python 3.11+ stdlib); compile in HBuilderX + "
        "DevEco Studio and verify on physical Android and HarmonyOS NEXT devices."
    )
    return redact_text("\n".join(lines))


def render_uts_parity_markdown(report: dict[str, Any]) -> str:
    """Render PR-ready redacted Markdown report for `uts-parity`."""
    verdict = "PASS" if report["status"] == "pass" else "FAIL"
    inp = report["inputs"]
    summary = report["summary"]
    cp = report["contract_parity"]
    ps = report["permission_symmetry"]
    na = report["native_abi_audit"]

    lines: list[str] = [
        "# uni-app x Dual-Platform UTS Parity Report (`uts-parity`)",
        "",
        f"**Verdict:** `{verdict}` (`status={report['status']}`, `exit_code={report['exit_code']}`, `require_harmony={str(report['require_harmony']).lower()}`)",
        "",
        "## Audit Overview",
        "",
        "| Dimension | Status / Metrics |",
        "| --- | --- |",
        f"| Plugin | `{_md_cell(inp['plugin_dir_name'])}` (`layout={inp['layout']}`, `interface.uts={inp['has_interface_uts']}`, `app-android={inp['has_app_android']}`, `app-harmony={inp['has_app_harmony']}`) |",
        f"| `UP1xx` Exports & Contracts | interface={len(cp['interface_symbols']['functions'])} fns, android={len(cp['android_exports']['functions'])} fns, harmony={len(cp['harmony_exports']['functions'])} fns, drifts={len(cp['contract_drifts'])} |",
        f"| `UP2xx` Permission Symmetry | android={len(ps['android_permissions'])}, harmony={len(ps['harmony_permissions'])}, missing_harmony={len(ps['missing_in_harmony'])}, missing_android={len(ps['missing_in_android'])}, incomplete_user_grant={len(ps['incomplete_user_grant'])} |",
        f"| `UP3xx` Native ABI & 16 KB | android_16k=`{na['android_status']}` (arm64={na['android_arm64_count']}), harmony_abi=`{na['harmony_status']}` (arm64={na['harmony_arm64_count']}, legacy={','.join(na['legacy_harmony_abis']) or 'none'}) |",
        f"| Findings | `total={summary['total_findings']}`, `blocking={summary['blocking_count']}` (`UP101={summary['by_rule']['UP101']}`, `UP102={summary['by_rule']['UP102']}`, `UP201={summary['by_rule']['UP201']}`, `UP202={summary['by_rule']['UP202']}`, `UP301={summary['by_rule']['UP301']}`, `UP302={summary['by_rule']['UP302']}`) |",
        "",
        "## Findings (`UP1xx` – `UP3xx`)",
        "",
    ]

    if not report["findings"]:
        lines.append("No dual-platform parity or compliance findings detected.")
    else:
        lines.extend([
            "| Rule | Severity | Platform | Location | Symbol | Message | Recommendation |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ])
        for f in report["findings"]:
            loc = f"{f['location']}:{f['line']}" if f["line"] is not None else f["location"]
            lines.append(
                f"| `{f['rule_id']}` | `{f['severity']}` | `{f['platform']}` | `{_md_cell(loc)}` | "
                f"`{_md_cell(f['symbol'])}` | {_md_cell(f['message'])} | {_md_cell(f['recommendation'])} |"
            )

    lines.extend(["", "## Permission Symmetry Matrix (`UP2xx`)", ""])
    if ps["capability_matrix"]:
        lines.extend([
            "| Capability | Android Permissions | HarmonyOS Permissions | Symmetric |",
            "| --- | --- | --- | --- |",
        ])
        for row in ps["capability_matrix"]:
            a_col = ", ".join(row["android_permissions"]) or "*(missing)*"
            h_col = ", ".join(row["harmony_permissions"]) or "*(missing)*"
            sym = "yes" if row["symmetric"] else "NO"
            lines.append(
                f"| {_md_cell(row['label'])} | `{_md_cell(a_col)}` | `{_md_cell(h_col)}` | `{sym}` |"
            )
    else:
        lines.append("No sensitive Android or HarmonyOS permissions declared.")

    lines.extend(["", "## Provenance & Honest Scope Boundaries", ""])
    for note in report["provenance"]["notes"]:
        lines.append(f"- {_md_cell(note)}")
    lines.append("")
    return redact_text("\n".join(lines))


def render_uts_parity_html(report: dict[str, Any]) -> str:
    """Render zero-script CSP-hardened (`script-src 'none'`) static HTML report."""
    is_pass = report["status"] == "pass"
    badge_cls = "status-pass" if is_pass else "status-fail"
    badge_txt = "PASS" if is_pass else "FAIL"
    inp = report["inputs"]
    summary = report["summary"]
    cp = report["contract_parity"]
    ps = report["permission_symmetry"]
    na = report["native_abi_audit"]

    finding_rows = "".join(
        "<tr>"
        f"<td><code>{_esc(f['rule_id'])}</code></td>"
        f"<td><span class='pill pill-{_esc(f['severity'])}'>{_esc(f['severity'].upper())}</span></td>"
        f"<td><code>{_esc(f['platform'])}</code></td>"
        f"<td><code>{_esc(f['location'] + (':' + str(f['line']) if f['line'] is not None else ''))}</code></td>"
        f"<td><code>{_esc(f['symbol'])}</code></td>"
        f"<td>{_esc(f['message'])}<div class='small'><strong>Fix:</strong> {_esc(f['recommendation'])}</div></td>"
        "</tr>"
        for f in report["findings"]
    )
    findings_section = (
        "<div class='table-wrap'><table><thead><tr>"
        "<th>Rule</th><th>Severity</th><th>Platform</th><th>Location</th><th>Symbol</th><th>Details &amp; Recommendation</th>"
        f"</tr></thead><tbody>{finding_rows}</tbody></table></div>"
        if finding_rows
        else "<p class='muted'>No dual-platform parity or compliance findings detected.</p>"
    )

    perm_rows = "".join(
        "<tr>"
        f"<td>{_esc(row['label'])}</td>"
        f"<td><code>{_esc(', '.join(row['android_permissions']) or 'missing')}</code></td>"
        f"<td><code>{_esc(', '.join(row['harmony_permissions']) or 'missing')}</code></td>"
        f"<td><span class='pill {'pill-pass' if row['symmetric'] else 'pill-high'}'>{'YES' if row['symmetric'] else 'DRIFT'}</span></td>"
        "</tr>"
        for row in ps["capability_matrix"]
    )
    perm_section = (
        "<div class='table-wrap'><table><thead><tr>"
        "<th>Capability</th><th>Android Permissions</th><th>HarmonyOS Permissions</th><th>Symmetric</th>"
        f"</tr></thead><tbody>{perm_rows}</tbody></table></div>"
        if perm_rows
        else "<p class='muted'>No sensitive Android or HarmonyOS permissions declared.</p>"
    )

    notes_html = "".join(f"<li>{_esc(note)}</li>" for note in report["provenance"]["notes"])

    return redact_text(
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<meta http-equiv='Content-Security-Policy' content=\"{UTS_PARITY_HTML_CSP}\">"
        f"<title>aar2uts uts-parity · {_esc(inp['plugin_dir_name'])}</title><style>"
        "*{box-sizing:border-box}"
        "body{margin:0;background:#f3f6fa;color:#142130;font:14px/1.6 system-ui,-apple-system,sans-serif}"
        "main{max-width:1280px;margin:28px auto;padding:28px;background:#fff;border:1px solid #d5dfe9;border-radius:14px}"
        "header{display:flex;justify-content:space-between;align-items:baseline;flex-wrap:wrap;gap:12px;border-bottom:2px solid #e2e8f0;padding-bottom:14px}"
        "h1{margin:0;font-size:25px}h2{margin:24px 0 10px;font-size:18px}"
        ".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px;margin:18px 0}"
        ".card{background:#f8fafc;border:1px solid #dce5ef;border-radius:10px;padding:12px 14px}"
        ".label{font-size:11px;text-transform:uppercase;color:#526477;font-weight:700}"
        ".value{font-size:17px;font-weight:700;margin-top:4px}.small{font-size:12px;color:#526477;overflow-wrap:anywhere}"
        ".muted{color:#64748b}"
        ".status-badge{display:inline-block;padding:2px 10px;border-radius:999px;font-size:13px;font-weight:700}"
        ".status-pass{background:#dcfce7;color:#166534}.status-fail{background:#fee2e2;color:#991b1b}"
        ".pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700}"
        ".pill-high{background:#fee2e2;color:#991b1b}.pill-medium{background:#fef3c7;color:#92400e}"
        ".pill-low{background:#e0f2fe;color:#075985}.pill-pass{background:#dcfce7;color:#166534}"
        ".table-wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:13px}"
        "th,td{border:1px solid #dce3eb;padding:9px 10px;text-align:left;vertical-align:top;overflow-wrap:anywhere}"
        "th{background:#eef3f8}tbody tr:nth-child(even){background:#f8fafc}"
        "code{font-family:ui-monospace,Consolas,monospace;font-size:92%}"
        ".banner{margin:16px 0;padding:14px 18px;border-radius:10px;border-left:5px solid #0f766e;background:#f0fdfa;color:#134e4a}"
        "</style></head><body><main>"
        f"<header><h1>aar2uts uts-parity</h1><div class='small'>Android &lt;-&gt; HarmonyOS NEXT Dual-Platform UTS Parity Gate · aar2uts {_esc(report['tool_version'])}</div></header>"
        "<section class='banner'><strong>Offline Static Parity Gate Only</strong>: "
        "Python 3.11+ standard library only. Host paths and secret prefixes are redacted. "
        "Compile in HBuilderX + DevEco Studio and validate on physical Android and HarmonyOS NEXT devices.</section>"
        "<section class='grid'>"
        f"<div class='card'><div class='label'>Verdict</div><div class='value'><span class='status-badge {badge_cls}'>{badge_txt}</span></div><div class='small'>exit_code={_esc(str(report['exit_code']))} · require_harmony={_esc(str(report['require_harmony']).lower())}</div></div>"
        f"<div class='card'><div class='label'>Plugin</div><div class='value'><code>{_esc(inp['plugin_dir_name'])}</code></div><div class='small'>android={_esc(str(inp['has_app_android']).lower())} · harmony={_esc(str(inp['has_app_harmony']).lower())}</div></div>"
        f"<div class='card'><div class='label'>UP1xx Contracts</div><div class='value'>{_esc(str(len(cp['interface_symbols']['functions'])))} interface fn(s)</div><div class='small'>android={_esc(str(len(cp['android_exports']['functions'])))} · harmony={_esc(str(len(cp['harmony_exports']['functions'])))} · drifts={_esc(str(len(cp['contract_drifts'])))}</div></div>"
        f"<div class='card'><div class='label'>UP2xx Permissions</div><div class='value'>{_esc(str(len(ps['android_permissions'])))} / {_esc(str(len(ps['harmony_permissions'])))}</div><div class='small'>asym={_esc(str(len(ps['missing_in_harmony']) + len(ps['missing_in_android'])))} · meta_gaps={_esc(str(len(ps['incomplete_user_grant'])))}</div></div>"
        f"<div class='card'><div class='label'>UP3xx Native ABI</div><div class='value'><code>{_esc(na['android_status'])}</code> / <code>{_esc(na['harmony_status'])}</code></div><div class='small'>android_arm64={_esc(str(na['android_arm64_count']))} · harmony_arm64={_esc(str(na['harmony_arm64_count']))}</div></div>"
        "</section>"
        "<h2>Parity Findings (<code>UP1xx</code> – <code>UP3xx</code>)</h2>"
        f"{findings_section}"
        "<h2>Permission Symmetry Matrix (<code>UP2xx</code>)</h2>"
        f"{perm_section}"
        "<h2>Provenance &amp; Scope Boundaries</h2>"
        f"<ul>{notes_html}</ul>"
        "</main></body></html>\n"
    )


def _compute_uts_parity_bundle(
    plugin_dir: str | Path,
    *,
    require_harmony: bool = False,
    emit_artifacts: bool = False,
) -> tuple[dict[str, Any], dict[str, str]]:
    resolved_root, utssdk_dir, layout = _validate_plugin_root(plugin_dir)

    # Strictly refuse any symlinks anywhere inside the scanned UTS tree.
    _scan_dir_for_symlinks(utssdk_dir, resolved_root)

    has_interface_uts = (utssdk_dir / "interface.uts").is_file()
    has_app_android = (utssdk_dir / "app-android").is_dir()
    has_app_harmony = (utssdk_dir / "app-harmony").is_dir()

    contract_summary, contract_findings, contract_files = _audit_contract_parity(
        utssdk_dir,
        resolved_root,
        has_app_android=has_app_android,
        has_app_harmony=has_app_harmony,
        require_harmony=require_harmony,
    )
    perm_summary, perm_findings, perm_files = _audit_permission_symmetry(
        utssdk_dir,
        resolved_root,
        has_app_harmony=has_app_harmony,
        require_harmony=require_harmony,
    )
    android_libs, android_native_findings, android_native_files = _scan_android_native_libs(
        utssdk_dir,
        resolved_root,
    )
    harmony_libs, harmony_native_findings, harmony_native_files = _scan_harmony_native_libs(
        utssdk_dir,
        resolved_root,
        android_libraries=android_libs,
        has_app_harmony=has_app_harmony,
        require_harmony=require_harmony,
    )

    all_findings = sorted(
        [*contract_findings, *perm_findings, *android_native_findings, *harmony_native_findings],
        key=lambda item: (
            -SEVERITY_RANK[item["severity"]],
            item["rule_id"],
            item["platform"],
            item["location"],
            item["line"] if item["line"] is not None else -1,
            item["symbol"],
        ),
    )

    blocking_count = sum(1 for item in all_findings if item["blocking"])
    by_severity = {
        "high": sum(1 for item in all_findings if item["severity"] == "high"),
        "medium": sum(1 for item in all_findings if item["severity"] == "medium"),
        "low": sum(1 for item in all_findings if item["severity"] == "low"),
    }
    by_rule = {
        code: sum(1 for item in all_findings if item["rule_id"] == code)
        for code in ("UP101", "UP102", "UP201", "UP202", "UP301", "UP302")
    }

    android_elf64 = [lib for lib in android_libs if lib["elf_class"] == 64]
    android_arm64_count = sum(
        1 for lib in android_libs if lib["abi"] == "arm64-v8a" or lib["detected_abi"] == "arm64-v8a"
    )
    if android_native_findings:
        android_native_status = "fail"
    elif not android_elf64:
        android_native_status = "no_64bit_native_libs"
    else:
        android_native_status = "pass"

    harmony_arm64_count = sum(
        1
        for lib in harmony_libs
        if lib["abi"] == "arm64-v8a" and lib["detected_abi"] == "arm64-v8a" and lib["status"] != "invalid_elf"
    )
    legacy_harmony_abis = sorted({
        lib["abi"] for lib in harmony_libs if lib["abi"] in LEGACY_HARMONY_ABIS
    })
    if harmony_native_findings:
        harmony_native_status = "fail"
    elif not has_app_harmony:
        harmony_native_status = "not_present"
    elif not harmony_libs:
        harmony_native_status = "no_native_libs"
    else:
        harmony_native_status = "pass"

    status = "fail" if blocking_count > 0 else "pass"
    exit_code = 1 if blocking_count > 0 else 0

    artifact_files = (
        ["uts-parity-report.json", "uts-parity-report.md", "uts-parity-report.html"]
        if emit_artifacts
        else []
    )
    scanned_files = sorted(set([*contract_files, *perm_files, *android_native_files, *harmony_native_files]))

    report: dict[str, Any] = {
        "schema_version": 1,
        "tool": "aar2uts",
        "tool_version": __version__,
        "command": "uts-parity",
        "status": status,
        "exit_code": exit_code,
        "require_harmony": require_harmony,
        "inputs": {
            "plugin_dir_name": redact_text(resolved_root.name),
            "layout": layout,
            "has_interface_uts": has_interface_uts,
            "has_app_android": has_app_android,
            "has_app_harmony": has_app_harmony,
            "scanned_files": scanned_files,
            "scanned_file_count": len(scanned_files),
        },
        "summary": {
            "total_findings": len(all_findings),
            "blocking_count": blocking_count,
            "by_severity": by_severity,
            "by_rule": by_rule,
            "android_16k_status": android_native_status,
            "harmony_abi_status": harmony_native_status,
        },
        "contract_parity": contract_summary,
        "permission_symmetry": perm_summary,
        "native_abi_audit": {
            "android_status": android_native_status,
            "harmony_status": harmony_native_status,
            "android_libraries": android_libs,
            "harmony_libraries": harmony_libs,
            "android_arm64_count": android_arm64_count,
            "harmony_arm64_count": harmony_arm64_count,
            "legacy_harmony_abis": legacy_harmony_abis,
        },
        "findings": all_findings,
        "artifacts": {
            "emitted": emit_artifacts,
            "files": artifact_files,
        },
        "provenance": {
            "analysis": "static_uts_dual_platform_parity",
            "offline": True,
            "inputs_modified": False,
            "redacted": True,
            "device_verified": False,
            "hbuilderx_compiled": False,
            "deveco_compiled": False,
            "notes": [
                "Offline static dual-platform parity audit only (pure Python 3.11+ standard library, zero network).",
                "Input <plugin-dir> is inspected strictly read-only and never modified; symlinks are refused.",
                "Host user paths (<USER_HOME>) and secret prefixes (<REDACTED_SECRET>) are redacted across all outputs.",
                "Passing static uts-parity does not replace HBuilderX / DevEco Studio compilation or physical Android & HarmonyOS NEXT device validation.",
            ],
        },
    }

    report = redact_value(report)

    files: dict[str, str] = {}
    if emit_artifacts:
        files["uts-parity-report.json"] = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
        files["uts-parity-report.md"] = render_uts_parity_markdown(report)
        files["uts-parity-report.html"] = render_uts_parity_html(report)

    return report, files


def audit_uts_parity(
    plugin_dir: str | Path,
    *,
    require_harmony: bool = False,
) -> dict[str, Any]:
    """Run strictly read-only Android <-> HarmonyOS NEXT UTS parity audit in memory (zero files written)."""
    report, _ = _compute_uts_parity_bundle(
        plugin_dir,
        require_harmony=require_harmony,
        emit_artifacts=False,
    )
    return report


def run_uts_parity_to_dir(
    plugin_dir: str | Path,
    *,
    output_dir: str | Path | None = None,
    require_harmony: bool = False,
) -> dict[str, Any]:
    """Run UTS dual-platform parity audit, optionally writing create-only JSON/MD/HTML reports to output_dir."""
    if output_dir is None:
        return audit_uts_parity(plugin_dir, require_harmony=require_harmony)

    try:
        out_path = _validate_upgrade_out_dir(output_dir)
    except Aar2UtsError as err:
        raise Aar2UtsError(
            err.code,
            redact_text(err.message),
            path=redact_text(err.path) if err.path is not None else None,
            exit_code=err.exit_code,
        ) from err

    resolved_root, _, _ = _validate_plugin_root(plugin_dir)
    if out_path.resolve().is_relative_to(resolved_root):
        raise Aar2UtsError(
            E_ARGUMENT,
            "Audit --out directory must be outside the read-only plugin directory.",
        )

    report, files = _compute_uts_parity_bundle(
        plugin_dir,
        require_harmony=require_harmony,
        emit_artifacts=True,
    )

    try:
        out_path.mkdir(parents=False, exist_ok=False)
    except FileExistsError as exc:
        raise Aar2UtsError(
            E_OUTPUT_EXISTS,
            redact_text(f"Refusing to overwrite existing output path: {out_path}"),
            path=redact_text(str(out_path)),
        ) from exc
    except OSError as exc:
        raise Aar2UtsError(
            E_IO,
            redact_text(f"Failed to create output directory {out_path}: {exc}"),
            path=redact_text(str(out_path)),
        ) from exc

    try:
        for rel_path, content in files.items():
            dest = out_path / rel_path
            with dest.open("x", encoding="utf-8", newline="\n") as fh:
                fh.write(content)
    except OSError as exc:
        raise Aar2UtsError(
            E_IO,
            redact_text(f"Failed while writing uts-parity reports to {out_path}: {exc}"),
            path=redact_text(str(out_path)),
        ) from exc

    return report
