"""HarmonyOS NEXT NAPI & UTS Parity Gate (HM1xx-HM3xx) — pure Python 3.11+ stdlib."""

from __future__ import annotations

import html
import json
from pathlib import Path
import re
from typing import Any

from . import __version__
from .errors import Aar2UtsError, E_ARCHIVE, E_ARGUMENT, E_IO, E_NOT_FOUND, E_OUTPUT_EXISTS
from .parser import scan_archive_for_upgrade
from .upgrade import _validate_upgrade_out_dir

MAX_SOURCE_FILE_BYTES = 4 * 1024 * 1024
MAX_SOURCE_FILES = 500
HARMONY_HTML_CSP = (
    "default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; "
    "base-uri 'none'; form-action 'none'"
)

SEVERITY_RANK: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
}

UTS_EXTENSIONS = frozenset({".uts", ".ts"})
NATIVE_SRC_EXTENSIONS = frozenset({".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".hxx"})

# Mandatory redaction patterns: host user home paths & secret tokens.
_WIN_USER_HOME_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])[A-Za-z]:(?:\\\\|\\|/)Users(?:\\\\|\\|/)[^\\/\s\"'`,;:|<>()\[\]{}]+"
)
_POSIX_USER_HOME_RE = re.compile(
    r"(?<![A-Za-z0-9_])/(?:Users|home)/[^/\s\"'`,;:|<>()\[\]{}]+"
)
_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{6,}"),
    re.compile(r"(?<![A-Za-z0-9])ghp_[A-Za-z0-9_]{6,}"),
    re.compile(r"(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{6,}"),
    re.compile(r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{8,}"),
    re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{8,}"),
    re.compile(r"(?<![A-Za-z0-9])xoxb-[0-9A-Za-z-]{6,}"),
)

# HM1xx patterns (UTS / ArkTS strict typing & concurrency)
_EXPORT_FN_RE = re.compile(
    r"^\s*export\s+(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*(?::\s*([^{=]+))?\{"
)
_EXPORT_ARROW_OBJ_RE = re.compile(
    r"^\s*export\s+const\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>\s*\(\s*\{"
)
_EXPORT_UNTYPED_CONST_OBJ_RE = re.compile(
    r"^\s*export\s+const\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\{"
)
_ANY_UNKNOWN_TYPE_RE = re.compile(
    r"(?::\s*(?:any|unknown)\b|\bas\s+(?:any|unknown)\b|<\s*(?:any|unknown)\s*>|"
    r"\b(?:Array|Record|Map|Set|Promise)\s*<[^>\n]*\b(?:any|unknown)\b[^>\n]*>)"
)
_EVAL_OR_FUNC_RE = re.compile(r"(?:\beval\s*\(|\bnew\s+Function\s*\()")
_OBJECT_ASSIGN_RE = re.compile(r"\bObject\.assign\s*\(")
_DELETE_PROP_RE = re.compile(r"\bdelete\s+[A-Za-z_][A-Za-z0-9_$.]*\s*(?:\[|\.)")
_FOR_IN_RE = re.compile(r"\bfor\s*\(\s*(?:const|let|var)\s+[A-Za-z_][A-Za-z0-9_]*\s+in\b")
_DYNAMIC_BRACKET_ASSIGN_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\[\s*(?:(['\"])[^'\"]*\2|([A-Za-z_][A-Za-z0-9_.]*))\s*\]\s*=(?!=)"
)
_SAFE_INDEX_NAMES = frozenset({"i", "j", "k", "n", "idx", "index", "pos", "offset"})
_CALLBACK_OBJ_LITERAL_RE = re.compile(
    r"\b(callback|onResult|onEvent|onSuccess|onFail|onError|resolve|emit|notify|dispatch)\s*(?:\?\.)?\(\s*\{"
)
_ANDROID_CONTEXT_RE = re.compile(
    r"\b(UTSAndroid|android\.content\.Context|getAppContext|getUniActivity|Looper\.getMainLooper|"
    r"android\.app\.Activity|android\.os\.Looper|android\.os\.Handler|Activity)\b"
)
_CALLBACK_REG_RE = re.compile(
    r"(?:@UTSJS\.keepAlive|\b(?:register|subscribe|add[A-Z]\w*Listener|set[A-Z]\w*Listener|on[A-Z]\w*Callback)\s*\()"
)
_STALENESS_TOKEN_RE = re.compile(
    r"\b(activeSubscriptionId|subscriptionId|generationId|stalenessToken|callbackToken)\b"
)
_CLEANUP_TEARDOWN_RE = re.compile(
    r"\b(dispose|unregister|removeListener|unsubscribe|invalidateSubscriptionGuard|release)\s*\("
)
_SENDABLE_OR_NAPI_TSFN_RE = re.compile(
    r"(?:@Sendable\b|\bnapi_create_threadsafe_function\b|\bUIAbilityContext\b)"
)
_HARMONY_GUARD_RE = re.compile(r"(?:#ifdef\s+APP-HARMONY|\bUIAbilityContext\b|@kit\.AbilityKit)")

# HM2xx patterns (C/C++ JNI -> HarmonyOS Node-API)
_CPP_JNI_EXPORT_RE = re.compile(r"\b(JNIEXPORT|JNICALL|JNI_OnLoad)\b")
_CPP_JNI_JAVA_FN_RE = re.compile(r"\b(Java_[A-Za-z0-9_]+)\s*\(")
_CPP_JNI_ASYNC_RE = re.compile(
    r"\b(AttachCurrentThread(?:AsDaemon)?|DetachCurrentThread|JavaVM|GetJavaVM|NewGlobalRef|NewWeakGlobalRef)\b"
)
_CPP_JNI_REFLECT_RE = re.compile(
    r"\b(FindClass|GetObjectClass|GetMethodID|GetStaticMethodID|GetFieldID|GetStaticFieldID|"
    r"Call(?:Void|Object|Boolean|Byte|Char|Short|Int|Long|Float|Double)Method|"
    r"CallStatic(?:Void|Object|Boolean|Int|Long)Method|GetObjectField|SetObjectField)\b"
)
_CPP_NAPI_CREATE_TSFN_RE = re.compile(r"\bnapi_create_threadsafe_function\b")
_CPP_NAPI_RELEASE_TSFN_RE = re.compile(r"\bnapi_release_threadsafe_function\b")


def redact_text(text: str) -> str:
    """Redact host user home paths to <USER_HOME> and secret tokens to <REDACTED_SECRET>."""
    out = _WIN_USER_HOME_RE.sub("<USER_HOME>", text)
    out = _POSIX_USER_HOME_RE.sub("<USER_HOME>", out)
    for pattern in _SECRET_PATTERNS:
        out = pattern.sub("<REDACTED_SECRET>", out)
    return out


def redact_value(value: Any) -> Any:
    """Recursively redact strings in nested dicts/lists/tuples."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if isinstance(value, tuple):
        return [redact_value(item) for item in value]
    if isinstance(value, dict):
        return {str(k): redact_value(v) for k, v in value.items()}
    return value


def redact_error_dict(error_payload: dict[str, Any]) -> dict[str, Any]:
    """Return a redacted copy of an Aar2UtsError.to_dict() payload."""
    return redact_value(error_payload)


def _strip_comments_and_mask_strings(source: str) -> tuple[str, str]:
    """Return (code_without_comments, code_without_comments_and_string_contents) preserving newlines."""
    no_comments: list[str] = []
    no_strings: list[str] = []
    n = len(source)
    i = 0
    in_line_comment = False
    in_block_comment = False
    quote: str | None = None

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
                no_comments.append("\n")
                no_strings.append("\n")
            else:
                no_comments.append(" ")
                no_strings.append(" ")
            i += 1
            continue

        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                no_comments.append("  ")
                no_strings.append("  ")
                i += 2
            elif ch == "\n":
                no_comments.append("\n")
                no_strings.append("\n")
                i += 1
            else:
                no_comments.append(" ")
                no_strings.append(" ")
                i += 1
            continue

        if quote is not None:
            if ch == "\\" and i + 1 < n:
                no_comments.append(ch + nxt)
                no_strings.append("\n" if nxt == "\n" else "  ")
                i += 2
                continue
            if ch == quote:
                quote = None
                no_comments.append(ch)
                no_strings.append(ch)
                i += 1
                continue
            no_comments.append(ch)
            no_strings.append("\n" if ch == "\n" else " ")
            i += 1
            continue

        if ch == "/" and nxt == "/":
            in_line_comment = True
            no_comments.append("  ")
            no_strings.append("  ")
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            no_comments.append("  ")
            no_strings.append("  ")
            i += 2
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            no_comments.append(ch)
            no_strings.append(ch)
            i += 1
            continue

        no_comments.append(ch)
        no_strings.append(ch)
        i += 1

    return "".join(no_comments), "".join(no_strings)


def _sanitize_cpp_ident(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", raw).strip("_")
    if not cleaned:
        return "Symbol"
    if cleaned[0].isdigit():
        return f"Fn_{cleaned}"
    return cleaned


def _decode_jni_segment(seg: str) -> str:
    def _unicode_repl(match: re.Match[str]) -> str:
        try:
            return chr(int(match.group(1), 16))
        except ValueError:
            return match.group(0)

    out = re.sub(r"_0([0-9a-fA-F]{4})", _unicode_repl, seg)
    out = out.replace("\x01", "_").replace("\x02", ";").replace("\x03", "[")
    return out


def parse_jni_symbol_to_napi(symbol: str, *, source: str) -> dict[str, Any]:
    """Deterministically map a JNI_OnLoad or Java_* symbol to a HarmonyOS Node-API binding."""
    if symbol == "JNI_OnLoad":
        return {
            "jni_symbol": "JNI_OnLoad",
            "source": source,
            "mapping_kind": "module_entrypoint",
            "java_class": None,
            "java_method": "JNI_OnLoad",
            "napi_symbol": "Init",
            "js_export": "<module_init>",
            "napi_registration": "napi_module_register",
            "migration_note": (
                "Replace JNI_OnLoad / RegisterNatives with NAPI Init(napi_env, napi_value) "
                "registered via napi_module_register(&g_harmony_module) and napi_define_properties."
            ),
        }

    if symbol.startswith("Java_"):
        body = symbol[5:]
        protected = body.replace("_1", "\x01").replace("_2", "\x02").replace("_3", "\x03")
        base_part, overload_sig = (protected.split("__", 1) + [None])[:2]
        segments = [_decode_jni_segment(part) for part in base_part.split("_") if part]
        if len(segments) >= 2:
            java_class = ".".join(segments[:-1])
            class_simple = segments[-2]
            java_method = segments[-1]
        elif len(segments) == 1:
            java_class = None
            class_simple = "Native"
            java_method = segments[0]
        else:
            java_class = None
            class_simple = "Native"
            java_method = "invoke"

        suffix = ""
        if overload_sig:
            sig_tag = _sanitize_cpp_ident(_decode_jni_segment(overload_sig))[:24]
            if sig_tag:
                suffix = f"_{sig_tag}"

        napi_fn = f"Napi_{_sanitize_cpp_ident(class_simple)}_{_sanitize_cpp_ident(java_method)}{suffix}"
        js_export = _sanitize_cpp_ident(f"{java_method}{suffix}")
        return {
            "jni_symbol": symbol,
            "source": source,
            "mapping_kind": "function_binding",
            "java_class": java_class,
            "java_method": java_method,
            "napi_symbol": napi_fn,
            "js_export": js_export,
            "napi_registration": "napi_define_properties",
            "migration_note": (
                f"Bind {napi_fn}(napi_env, napi_callback_info) as JS property '{js_export}' "
                "in napi_property_descriptor[] via napi_define_properties."
            ),
        }

    sanitized = _sanitize_cpp_ident(symbol)
    return {
        "jni_symbol": symbol,
        "source": source,
        "mapping_kind": "function_binding",
        "java_class": None,
        "java_method": symbol,
        "napi_symbol": f"Napi_{sanitized}",
        "js_export": sanitized,
        "napi_registration": "napi_define_properties",
        "migration_note": f"Expose Napi_{sanitized} via napi_define_properties and napi_module_register.",
    }


def _collect_readonly_files(
    root: Path,
    *,
    extensions: frozenset[str],
    label: str,
    prefer_subdir: str | None = None,
) -> tuple[list[tuple[str, str]], Path]:
    resolved_root = root.resolve()
    search_root = resolved_root
    if prefer_subdir is not None and (resolved_root / prefer_subdir).is_dir():
        search_root = (resolved_root / prefer_subdir).resolve()

    collected: list[tuple[str, str]] = []
    for candidate in sorted(search_root.rglob("*")):
        if not candidate.is_file():
            continue
        if candidate.suffix.lower() not in extensions:
            continue
        try:
            real_path = candidate.resolve()
        except OSError as exc:
            raise Aar2UtsError(E_IO, redact_text(f"Could not resolve {label} file: {exc}")) from exc
        if not real_path.is_relative_to(resolved_root):
            raise Aar2UtsError(
                E_ARGUMENT,
                redact_text(f"Refusing symlink escaping {label} directory: {candidate.name}"),
            )
        try:
            size = real_path.stat().st_size
            if size > MAX_SOURCE_FILE_BYTES:
                raise Aar2UtsError(
                    E_IO,
                    redact_text(
                        f"{label} file {candidate.name} exceeds max size ({size} > {MAX_SOURCE_FILE_BYTES} bytes)."
                    ),
                )
            text = real_path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise Aar2UtsError(E_IO, redact_text(f"Could not read {label} file {candidate.name}: {exc}")) from exc

        rel = real_path.relative_to(resolved_root).as_posix()
        collected.append((rel, text))
        if len(collected) > MAX_SOURCE_FILES:
            raise Aar2UtsError(
                E_ARGUMENT,
                f"{label} contains more than {MAX_SOURCE_FILES} source files.",
            )

    return collected, resolved_root


def _validate_dir_arg(path_arg: str | Path, *, flag_name: str) -> Path:
    raw = str(path_arg)
    if not raw.strip() or "\x00" in raw:
        raise Aar2UtsError(E_ARGUMENT, f"Invalid {flag_name} path.")
    target = Path(path_arg)
    if not target.exists():
        raise Aar2UtsError(E_NOT_FOUND, redact_text(f"{flag_name} directory not found: {raw}"), path=redact_text(raw))
    if not target.is_dir():
        raise Aar2UtsError(E_NOT_FOUND, redact_text(f"{flag_name} path is not a directory: {raw}"), path=redact_text(raw))
    return target


def _make_finding(
    *,
    rule_id: str,
    family: str,
    severity: str,
    fail_on: str,
    location: str,
    line: int | None,
    symbol: str,
    message: str,
    recommendation: str,
    harmony_target: str,
) -> dict[str, Any]:
    blocking = SEVERITY_RANK[severity] >= SEVERITY_RANK[fail_on]
    return {
        "rule_id": rule_id,
        "family": family,
        "severity": severity,
        "blocking": blocking,
        "location": redact_text(location),
        "line": line,
        "symbol": redact_text(symbol),
        "message": redact_text(message),
        "recommendation": redact_text(recommendation),
        "harmony_target": redact_text(harmony_target),
    }


def _find_matching_brace_end(lines: list[str], start_idx: int) -> int:
    depth = 0
    started = False
    for idx in range(start_idx, len(lines)):
        for ch in lines[idx]:
            if ch == "{":
                depth += 1
                started = True
            elif ch == "}":
                depth -= 1
                if started and depth <= 0:
                    return idx
    return len(lines) - 1


def _has_untyped_params(params_str: str) -> list[str]:
    stripped = params_str.strip()
    if not stripped:
        return []
    # Split top-level commas (outside <...>, (...), {...}).
    parts: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in stripped:
        if ch in "<({[":
            depth += 1
        elif ch in ">)}]":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
            continue
        buf.append(ch)
    if buf:
        parts.append("".join(buf).strip())

    untyped: list[str] = []
    for part in parts:
        if not part:
            continue
        token = part.lstrip(".").strip()
        if ":" not in token:
            name = token.split("=", 1)[0].strip().rstrip("?")
            if name and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
                untyped.append(name)
    return untyped


def _audit_uts_plugin(
    plugin_dir: str | Path | None,
    *,
    fail_on: str,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    if plugin_dir is None:
        return (
            {
                "provided": False,
                "name": None,
                "scanned_files": [],
                "scanned_file_count": 0,
                "has_app_harmony": False,
                "has_uiability_context": False,
                "has_staleness_guard": False,
                "has_cleanup_teardown": False,
            },
            [],
        )

    root = _validate_dir_arg(plugin_dir, flag_name="--plugin-dir")
    has_utssdk = (root / "utssdk").is_dir()
    files, _ = _collect_readonly_files(
        root,
        extensions=UTS_EXTENSIONS,
        label="--plugin-dir",
        prefer_subdir="utssdk" if has_utssdk else None,
    )
    if not has_utssdk and not files:
        raise Aar2UtsError(
            E_NOT_FOUND,
            redact_text(f"Missing utssdk/ directory or .uts/.ts sources in --plugin-dir: {plugin_dir}"),
            path=redact_text(str(plugin_dir)),
        )

    has_app_harmony = any("app-harmony/" in rel for rel, _ in files)
    harmony_texts = [text for rel, text in files if "app-harmony/" in rel]
    harmony_joined = "\n".join(harmony_texts)
    harmony_has_context = bool(re.search(r"\bUIAbilityContext\b", harmony_joined))
    harmony_has_staleness = bool(_STALENESS_TOKEN_RE.search(harmony_joined))
    harmony_has_cleanup = bool(_CLEANUP_TEARDOWN_RE.search(harmony_joined))
    harmony_has_sendable_or_guard = bool(
        re.search(r"@Sendable\b", harmony_joined) or (harmony_has_staleness and harmony_has_cleanup)
    )

    all_joined = "\n".join(text for _, text in files)
    any_staleness = bool(_STALENESS_TOKEN_RE.search(all_joined))
    any_cleanup = bool(_CLEANUP_TEARDOWN_RE.search(all_joined))

    findings: list[dict[str, Any]] = []

    for rel, raw_text in files:
        code_nc, code_ns = _strip_comments_and_mask_strings(raw_text)
        lines_ns = code_ns.splitlines()
        raw_has_harmony_guard = bool(_HARMONY_GUARD_RE.search(raw_text))
        in_app_harmony = "app-harmony/" in rel
        in_app_android = "app-android/" in rel

        # HM101: untyped / anonymous object literals across UTS boundaries
        for idx, line in enumerate(lines_ns):
            lineno = idx + 1
            sig_candidate = line
            if re.match(r"^\s*export\s+(?:default\s+)?(?:async\s+)?function\b", line) and "{" not in line:
                joined = [line.strip()]
                for lookahead in range(idx + 1, min(len(lines_ns), idx + 10)):
                    joined.append(lines_ns[lookahead].strip())
                    if "{" in lines_ns[lookahead]:
                        break
                sig_candidate = " ".join(joined)
            fn_match = _EXPORT_FN_RE.match(sig_candidate)
            if fn_match:
                fn_name = fn_match.group(1)
                params_str = fn_match.group(2) or ""
                ret_str = (fn_match.group(3) or "").strip()

                # Inline anonymous object parameter type
                if re.search(r":\s*\{", params_str):
                    findings.append(
                        _make_finding(
                            rule_id="HM101",
                            family="HM1xx",
                            severity="high",
                            fail_on=fail_on,
                            location=rel,
                            line=lineno,
                            symbol=fn_name,
                            message=(
                                f"Exported UTS function '{fn_name}' uses an inline anonymous object parameter type, "
                                "which fails ArkTS strict structural typing (arkts-no-obj-literals-as-types)."
                            ),
                            recommendation=(
                                f"Declare an explicit `export interface {fn_name[0].upper() + fn_name[1:]}Options` "
                                "in utssdk/interface.uts and annotate the parameter with it."
                            ),
                            harmony_target="utssdk/interface.uts & app-harmony/index.uts",
                        )
                    )

                # Inline anonymous object return type
                if ret_str.startswith("{"):
                    findings.append(
                        _make_finding(
                            rule_id="HM101",
                            family="HM1xx",
                            severity="high",
                            fail_on=fail_on,
                            location=rel,
                            line=lineno,
                            symbol=fn_name,
                            message=(
                                f"Exported UTS function '{fn_name}' declares an inline anonymous object return type, "
                                "which is disallowed by ArkTS."
                            ),
                            recommendation=(
                                f"Define a named `export interface {fn_name[0].upper() + fn_name[1:]}Result` "
                                "and use it as the explicit return type."
                            ),
                            harmony_target="utssdk/interface.uts & app-harmony/index.uts",
                        )
                    )

                # Untyped parameters (HM102)
                for pname in _has_untyped_params(params_str):
                    findings.append(
                        _make_finding(
                            rule_id="HM102",
                            family="HM1xx",
                            severity="high",
                            fail_on=fail_on,
                            location=rel,
                            line=lineno,
                            symbol=f"{fn_name}({pname})",
                            message=(
                                f"Exported UTS function '{fn_name}' has untyped parameter '{pname}' "
                                "(implicit any forbidden by ArkTS AOT)."
                            ),
                            recommendation=f"Add an explicit ArkTS type annotation to parameter '{pname}'.",
                            harmony_target="utssdk/app-harmony/index.uts",
                        )
                    )

                # Exported function without concrete named return type returning raw object literal
                lacks_typed_ret = (not ret_str) or bool(
                    re.fullmatch(r"(?:any|unknown|object|Object|Promise\s*<\s*(?:any|unknown|object)\s*>)", ret_str)
                )
                if lacks_typed_ret:
                    end_idx = _find_matching_brace_end(lines_ns, idx)
                    for body_idx in range(idx, end_idx + 1):
                        body_line = lines_ns[body_idx]
                        if re.search(r"\breturn\s*\{", body_line) and not re.search(
                            r"\bas\s+[A-Z][A-Za-z0-9_]*\b", body_line
                        ):
                            findings.append(
                                _make_finding(
                                    rule_id="HM101",
                                    family="HM1xx",
                                    severity="high",
                                    fail_on=fail_on,
                                    location=rel,
                                    line=body_idx + 1,
                                    symbol=fn_name,
                                    message=(
                                        f"Function '{fn_name}' returns an untyped object literal across the UTS "
                                        "plugin boundary without an explicit interface/type return annotation."
                                    ),
                                    recommendation=(
                                        "Annotate the function return type with a named `interface` or `class` "
                                        "(arkts-no-untyped-obj-literals)."
                                    ),
                                    harmony_target="utssdk/app-harmony/index.uts",
                                )
                            )
                            break

            arrow_match = _EXPORT_ARROW_OBJ_RE.match(line)
            if arrow_match:
                fn_name = arrow_match.group(1)
                findings.append(
                    _make_finding(
                        rule_id="HM101",
                        family="HM1xx",
                        severity="high",
                        fail_on=fail_on,
                        location=rel,
                        line=lineno,
                        symbol=fn_name,
                        message=(
                            f"Exported arrow function '{fn_name}' returns an untyped anonymous object literal "
                            "without an explicit interface return type."
                        ),
                        recommendation="Declare a named `interface` return type for ArkTS compatibility.",
                        harmony_target="utssdk/app-harmony/index.uts",
                    )
                )

            const_obj_match = _EXPORT_UNTYPED_CONST_OBJ_RE.match(line)
            if const_obj_match and not re.search(r"\bas\s+[A-Z][A-Za-z0-9_]*\b", line):
                const_name = const_obj_match.group(1)
                findings.append(
                    _make_finding(
                        rule_id="HM101",
                        family="HM1xx",
                        severity="high",
                        fail_on=fail_on,
                        location=rel,
                        line=lineno,
                        symbol=const_name,
                        message=(
                            f"Exported constant '{const_name}' initializes an untyped object literal without "
                            "an explicit interface/type annotation."
                        ),
                        recommendation=(
                            f"Annotate `export const {const_name}: <ExplicitInterface> = {{ ... }}`."
                        ),
                        harmony_target="utssdk/app-harmony/index.uts",
                    )
                )

            cb_obj_match = _CALLBACK_OBJ_LITERAL_RE.search(line)
            if cb_obj_match and not re.search(r"\bas\s+[A-Z][A-Za-z0-9_]*\b", line):
                cb_name = cb_obj_match.group(1)
                findings.append(
                    _make_finding(
                        rule_id="HM101",
                        family="HM1xx",
                        severity="high",
                        fail_on=fail_on,
                        location=rel,
                        line=lineno,
                        symbol=cb_name,
                        message=(
                            f"Untyped anonymous object literal passed directly into boundary callback '{cb_name}(...)'."
                        ),
                        recommendation=(
                            "Construct a typed object implementing a named `interface` before invoking the callback."
                        ),
                        harmony_target="utssdk/app-harmony/index.uts",
                    )
                )

            # HM102: dynamic JS/TS patterns banned by ArkTS AOT
            any_match = _ANY_UNKNOWN_TYPE_RE.search(line)
            if any_match:
                findings.append(
                    _make_finding(
                        rule_id="HM102",
                        family="HM1xx",
                        severity="high",
                        fail_on=fail_on,
                        location=rel,
                        line=lineno,
                        symbol=any_match.group(0).strip(),
                        message=(
                            f"Dynamic type annotation/cast `{any_match.group(0).strip()}` is forbidden by "
                            "ArkTS AOT (arkts-no-any-unknown)."
                        ),
                        recommendation="Replace `any`/`unknown` with concrete ArkTS types, unions, or named interfaces.",
                        harmony_target="utssdk/app-harmony/index.uts",
                    )
                )

            eval_match = _EVAL_OR_FUNC_RE.search(line)
            if eval_match:
                findings.append(
                    _make_finding(
                        rule_id="HM102",
                        family="HM1xx",
                        severity="high",
                        fail_on=fail_on,
                        location=rel,
                        line=lineno,
                        symbol=eval_match.group(0).strip(),
                        message="Dynamic code evaluation (`eval` / `new Function`) is disallowed in ArkTS AOT.",
                        recommendation="Remove dynamic code evaluation and use static compiled ArkTS functions.",
                        harmony_target="utssdk/app-harmony/index.uts",
                    )
                )

            if _OBJECT_ASSIGN_RE.search(line):
                findings.append(
                    _make_finding(
                        rule_id="HM102",
                        family="HM1xx",
                        severity="high",
                        fail_on=fail_on,
                        location=rel,
                        line=lineno,
                        symbol="Object.assign",
                        message="`Object.assign(...)` dynamic object mutation is disallowed in ArkTS strict mode.",
                        recommendation="Copy fields explicitly into a typed interface or class instance.",
                        harmony_target="utssdk/app-harmony/index.uts",
                    )
                )

            if _DELETE_PROP_RE.search(line):
                findings.append(
                    _make_finding(
                        rule_id="HM102",
                        family="HM1xx",
                        severity="high",
                        fail_on=fail_on,
                        location=rel,
                        line=lineno,
                        symbol="delete",
                        message="The `delete` operator mutating object shape is banned in ArkTS (arkts-no-delete).",
                        recommendation="Use optional properties set to `undefined` or a `Map<string, T>`.",
                        harmony_target="utssdk/app-harmony/index.uts",
                    )
                )

            if _FOR_IN_RE.search(line):
                findings.append(
                    _make_finding(
                        rule_id="HM102",
                        family="HM1xx",
                        severity="high",
                        fail_on=fail_on,
                        location=rel,
                        line=lineno,
                        symbol="for..in",
                        message="`for..in` dynamic property enumeration is banned in ArkTS (arkts-no-for-in).",
                        recommendation="Iterate over a `Map` or explicitly typed array with `for..of`.",
                        harmony_target="utssdk/app-harmony/index.uts",
                    )
                )

            dyn_match = _DYNAMIC_BRACKET_ASSIGN_RE.search(line)
            if dyn_match:
                target_obj = dyn_match.group(1)
                idx_ident = dyn_match.group(3)
                if idx_ident is None or idx_ident not in _SAFE_INDEX_NAMES:
                    findings.append(
                        _make_finding(
                            rule_id="HM102",
                            family="HM1xx",
                            severity="high",
                            fail_on=fail_on,
                            location=rel,
                            line=lineno,
                            symbol=f"{target_obj}[...]=",
                            message=(
                                f"Dynamic bracket property mutation on `{target_obj}[...] = ...` "
                                "violates ArkTS static object layout (arkts-no-props-by-index)."
                            ),
                            recommendation="Use a `Map<string, T>` or statically declared interface properties.",
                            harmony_target="utssdk/app-harmony/index.uts",
                        )
                    )

        # HM103: Android-only lifecycle/context coupling & callback concurrency parity
        android_hits: list[tuple[int, str]] = []
        for idx, line in enumerate(lines_ns):
            m = _ANDROID_CONTEXT_RE.search(line)
            if m:
                android_hits.append((idx + 1, m.group(1)))

        if android_hits:
            first_line, first_sym = android_hits[0]
            if in_app_harmony:
                findings.append(
                    _make_finding(
                        rule_id="HM103",
                        family="HM1xx",
                        severity="high",
                        fail_on=fail_on,
                        location=rel,
                        line=first_line,
                        symbol=first_sym,
                        message=(
                            f"Android-only symbol `{first_sym}` used directly inside HarmonyOS source `{rel}`."
                        ),
                        recommendation=(
                            "Replace Android context/looper APIs with HarmonyOS `common.UIAbilityContext` "
                            "(`@kit.AbilityKit`) and ArkTS TaskPool / NAPI threadsafe dispatch."
                        ),
                        harmony_target="utssdk/app-harmony/index.uts",
                    )
                )
            elif (not in_app_android) or (not (has_app_harmony and harmony_has_context) and not raw_has_harmony_guard):
                sev = "high" if not in_app_android else "medium"
                findings.append(
                    _make_finding(
                        rule_id="HM103",
                        family="HM1xx",
                        severity=sev,
                        fail_on=fail_on,
                        location=rel,
                        line=first_line,
                        symbol=first_sym,
                        message=(
                            f"Android-only lifecycle/context dependency `{first_sym}` found without a "
                            "HarmonyOS `UIAbilityContext` counterpart or `#ifdef APP-HARMONY` platform guard."
                        ),
                        recommendation=(
                            "Add `utssdk/app-harmony/index.uts` injecting `common.UIAbilityContext` "
                            "(from `@kit.AbilityKit`) to mirror Android `UTSAndroid`/Context lifecycle."
                        ),
                        harmony_target="utssdk/app-harmony/index.uts",
                    )
                )

        # Check cross-thread callback registration missing @Sendable / staleness token / cleanup parity
        cb_reg_line: int | None = None
        cb_reg_sym: str = ""
        for idx, line in enumerate(code_nc.splitlines()):
            m = _CALLBACK_REG_RE.search(line)
            if m:
                cb_reg_line = idx + 1
                cb_reg_sym = m.group(0).rstrip("(").strip()
                break

        if cb_reg_line is not None:
            file_has_staleness = bool(_STALENESS_TOKEN_RE.search(code_nc))
            file_has_cleanup = bool(_CLEANUP_TEARDOWN_RE.search(code_nc))
            file_has_sendable = bool(_SENDABLE_OR_NAPI_TSFN_RE.search(raw_text))

            if in_app_harmony:
                if not file_has_staleness or not file_has_cleanup:
                    findings.append(
                        _make_finding(
                            rule_id="HM103",
                            family="HM1xx",
                            severity="high",
                            fail_on=fail_on,
                            location=rel,
                            line=cb_reg_line,
                            symbol=cb_reg_sym,
                            message=(
                                "HarmonyOS callback registration is missing `activeSubscriptionId` staleness guard "
                                "or explicit `dispose()` teardown."
                            ),
                            recommendation=(
                                "Track an incrementing `activeSubscriptionId`, recheck before dispatching callbacks, "
                                "and release native/ArkTS handles inside `dispose()`."
                            ),
                            harmony_target="utssdk/app-harmony/index.uts",
                        )
                    )
            else:
                if not file_has_staleness and not file_has_cleanup:
                    findings.append(
                        _make_finding(
                            rule_id="HM103",
                            family="HM1xx",
                            severity="high",
                            fail_on=fail_on,
                            location=rel,
                            line=cb_reg_line,
                            symbol=cb_reg_sym,
                            message=(
                                f"Callback registration `{cb_reg_sym}` lacks both an `activeSubscriptionId` "
                                "staleness token and explicit cleanup/dispose teardown for HarmonyOS concurrency parity."
                            ),
                            recommendation=(
                                "Pair callback registration with a monotonic `activeSubscriptionId` guard, "
                                "`dispose()` teardown, and `@Sendable` / NAPI threadsafe dispatch on HarmonyOS."
                            ),
                            harmony_target="utssdk/app-harmony/index.uts",
                        )
                    )
                elif not (has_app_harmony and harmony_has_sendable_or_guard) and not file_has_sendable:
                    findings.append(
                        _make_finding(
                            rule_id="HM103",
                            family="HM1xx",
                            severity="medium",
                            fail_on=fail_on,
                            location=rel,
                            line=cb_reg_line,
                            symbol=cb_reg_sym,
                            message=(
                                f"Callback registration `{cb_reg_sym}` lacks a HarmonyOS `@Sendable` / "
                                "threadsafe-callback parity counterpart under `utssdk/app-harmony/`."
                            ),
                            recommendation=(
                                "Add `utssdk/app-harmony/index.uts` with `@Sendable` payload models or "
                                "`napi_create_threadsafe_function` + `activeSubscriptionId` + `dispose()`."
                            ),
                            harmony_target="utssdk/app-harmony/index.uts",
                        )
                    )

    uts_audit = {
        "provided": True,
        "name": redact_text(root.name),
        "scanned_files": [rel for rel, _ in files],
        "scanned_file_count": len(files),
        "has_app_harmony": has_app_harmony,
        "has_uiability_context": harmony_has_context,
        "has_staleness_guard": harmony_has_staleness or any_staleness,
        "has_cleanup_teardown": harmony_has_cleanup or any_cleanup,
    }
    return uts_audit, findings


def _audit_native_and_jni(
    archive_scan: dict[str, Any],
    native_src: str | Path | None,
    *,
    fail_on: str,
) -> tuple[dict[str, Any], list[dict[str, Any]], bool]:
    elf_details: dict[tuple[str, str], dict[str, Any]] = archive_scan["elf_details"]
    findings: list[dict[str, Any]] = []
    mappings_by_key: dict[tuple[str, str], dict[str, Any]] = {}

    libraries_summary: list[dict[str, Any]] = []
    elf64_count = 0
    elf32_count = 0
    all_so_jni_symbols: set[str] = set()

    for key in sorted(elf_details):
        lib = elf_details[key]
        if lib["status"] == "invalid_elf":
            raise Aar2UtsError(
                E_ARCHIVE,
                redact_text(
                    f"Unable to parse ELF native library {lib['entry']}: {lib.get('error', 'invalid ELF')}"
                ),
                path=redact_text(archive_scan["filename"]),
            )
        if lib["elf_class"] == 64:
            elf64_count += 1
        elif lib["elf_class"] == 32:
            elf32_count += 1

        jni_syms = list(lib["jni_symbols"])
        all_so_jni_symbols.update(jni_syms)
        libraries_summary.append({
            "entry": lib["entry"],
            "abi": lib["abi"],
            "library": lib["library"],
            "elf_class": lib["elf_class"],
            "aligned_16k": lib["aligned_16k"],
            "sha256": lib.get("sha256"),
            "section_headers_present": lib["section_headers_present"],
            "jni_symbols": jni_syms,
            "non_jni_symbol_count": len(lib["non_jni_symbols"]),
        })

        for sym in jni_syms:
            m_item = parse_jni_symbol_to_napi(sym, source=lib["entry"])
            mappings_by_key[(sym, lib["entry"])] = m_item

        if jni_syms:
            findings.append(
                _make_finding(
                    rule_id="HM201",
                    family="HM2xx",
                    severity="high",
                    fail_on=fail_on,
                    location=lib["entry"],
                    line=None,
                    symbol=", ".join(jni_syms[:5]) + (" ..." if len(jni_syms) > 5 else ""),
                    message=(
                        f"Android ELF library `{lib['entry']}` exports {len(jni_syms)} JNI symbol(s) "
                        f"({', '.join(jni_syms[:3])}{'...' if len(jni_syms) > 3 else ''}) requiring "
                        "explicit HarmonyOS Node-API static binding."
                    ),
                    recommendation=(
                        "Recompile native C/C++ logic for HarmonyOS NEXT (arm64-v8a/x86_64) and bind "
                        "each exported symbol via `napi_module_register` + `napi_define_properties`."
                    ),
                    harmony_target="harmony-scaffold/utssdk/app-harmony/napi_bridge_stub.cpp",
                )
            )

    native_src_files: list[tuple[str, str]] = []
    native_src_name: str | None = None
    if native_src is not None:
        src_root = _validate_dir_arg(native_src, flag_name="--native-src")
        native_src_name = redact_text(src_root.name)
        native_src_files, _ = _collect_readonly_files(
            src_root,
            extensions=NATIVE_SRC_EXTENSIONS,
            label="--native-src",
        )
        if not native_src_files:
            raise Aar2UtsError(
                E_NOT_FOUND,
                redact_text(f"No C/C++ source or header files found in --native-src: {native_src}"),
                path=redact_text(str(native_src)),
            )

    for rel, raw_text in native_src_files:
        _, code_ns = _strip_comments_and_mask_strings(raw_text)
        lines_ns = code_ns.splitlines()

        jni_export_hit: tuple[int, str] | None = None
        src_java_syms: list[str] = []
        async_hits: list[tuple[int, str]] = []
        reflect_hits: list[tuple[int, str]] = []

        for idx, line in enumerate(lines_ns):
            lineno = idx + 1
            if jni_export_hit is None:
                m_exp = _CPP_JNI_EXPORT_RE.search(line)
                if m_exp:
                    jni_export_hit = (lineno, m_exp.group(1))
            for m_java in _CPP_JNI_JAVA_FN_RE.finditer(line):
                sym = m_java.group(1)
                if sym not in src_java_syms:
                    src_java_syms.append(sym)
            if "JNI_OnLoad" in line and "JNI_OnLoad" not in src_java_syms:
                if re.search(r"\bJNI_OnLoad\s*\(", line):
                    src_java_syms.append("JNI_OnLoad")

            for m_async in _CPP_JNI_ASYNC_RE.finditer(line):
                async_hits.append((lineno, m_async.group(1)))

            for m_ref in _CPP_JNI_REFLECT_RE.finditer(line):
                reflect_hits.append((lineno, m_ref.group(1)))

        for sym in src_java_syms:
            mappings_by_key[(sym, rel)] = parse_jni_symbol_to_napi(sym, source=rel)

        if jni_export_hit is not None or src_java_syms:
            first_line = jni_export_hit[0] if jni_export_hit else 1
            sym_label = ", ".join(src_java_syms[:4]) if src_java_syms else (jni_export_hit[1] if jni_export_hit else "JNIEXPORT")
            findings.append(
                _make_finding(
                    rule_id="HM201",
                    family="HM2xx",
                    severity="high",
                    fail_on=fail_on,
                    location=rel,
                    line=first_line,
                    symbol=sym_label,
                    message=(
                        f"C/C++ source `{rel}` declares JNI export surface (`{sym_label}`) incompatible "
                        "with HarmonyOS NEXT Node-API."
                    ),
                    recommendation=(
                        "Port JNI entrypoints to `napi_value` callbacks registered with "
                        "`napi_define_properties` and `napi_module_register`."
                    ),
                    harmony_target="harmony-scaffold/utssdk/app-harmony/napi_bridge_stub.cpp",
                )
            )

        if async_hits:
            first_line = async_hits[0][0]
            unique_syms = sorted({s for _, s in async_hits})
            findings.append(
                _make_finding(
                    rule_id="HM202",
                    family="HM2xx",
                    severity="high",
                    fail_on=fail_on,
                    location=rel,
                    line=first_line,
                    symbol=", ".join(unique_syms),
                    message=(
                        f"Async JNI threading / GlobalRef primitives ({', '.join(unique_syms)}) in `{rel}` "
                        "cannot be used on HarmonyOS and risk UAF crashes if naively bridged."
                    ),
                    recommendation=(
                        "Migrate background callbacks to `napi_create_threadsafe_function` + "
                        "`napi_call_threadsafe_function`, paired with explicit `napi_release_threadsafe_function` "
                        "teardown during dispose/unload."
                    ),
                    harmony_target="harmony-scaffold/utssdk/app-harmony/napi_bridge_stub.cpp",
                )
            )
        elif _CPP_NAPI_CREATE_TSFN_RE.search(code_ns) and not _CPP_NAPI_RELEASE_TSFN_RE.search(code_ns):
            # Also catch HarmonyOS NAPI threadsafe function missing release teardown!
            create_line = next(
                (i + 1 for i, l in enumerate(lines_ns) if _CPP_NAPI_CREATE_TSFN_RE.search(l)),
                1,
            )
            findings.append(
                _make_finding(
                    rule_id="HM202",
                    family="HM2xx",
                    severity="high",
                    fail_on=fail_on,
                    location=rel,
                    line=create_line,
                    symbol="napi_create_threadsafe_function",
                    message=(
                        f"`{rel}` creates a Node-API threadsafe function without calling "
                        "`napi_release_threadsafe_function`, risking UAF/leak on teardown."
                    ),
                    recommendation=(
                        "Call `napi_release_threadsafe_function(tsfn, napi_tsfn_abort)` in dispose/unload paths."
                    ),
                    harmony_target="harmony-scaffold/utssdk/app-harmony/napi_bridge_stub.cpp",
                )
            )

        if reflect_hits:
            first_line = reflect_hits[0][0]
            unique_ref = sorted({s for _, s in reflect_hits})
            findings.append(
                _make_finding(
                    rule_id="HM203",
                    family="HM2xx",
                    severity="medium",
                    fail_on=fail_on,
                    location=rel,
                    line=first_line,
                    symbol=", ".join(unique_ref[:5]) + (" ..." if len(unique_ref) > 5 else ""),
                    message=(
                        f"Dynamic JVM reflection ({', '.join(unique_ref[:4])}{'...' if len(unique_ref) > 4 else ''}) "
                        f"in `{rel}` has no JVM classloader equivalent in HarmonyOS Node-API."
                    ),
                    recommendation=(
                        "Replace JVM reflection with explicit NAPI blind-box property marshaling: "
                        "`napi_get_named_property`, `napi_get_value_string_utf8`, and `napi_create_object`."
                    ),
                    harmony_target="harmony-scaffold/utssdk/app-harmony/napi_bridge_stub.cpp",
                )
            )

    # Build deterministic 1-to-1 mapping (one entry per unique JNI symbol, listing all sources).
    grouped: dict[str, dict[str, Any]] = {}
    for (sym, src) in sorted(mappings_by_key, key=lambda pair: (pair[0] != "JNI_OnLoad", pair[0], pair[1])):
        item = mappings_by_key[(sym, src)]
        if sym not in grouped:
            entry = dict(item)
            entry["sources"] = [src]
            grouped[sym] = entry
        else:
            if src not in grouped[sym]["sources"]:
                grouped[sym]["sources"].append(src)
                grouped[sym]["source"] = ", ".join(grouped[sym]["sources"])

    jni_to_napi_mapping = [
        grouped[sym]
        for sym in sorted(grouped, key=lambda s: (s != "JNI_OnLoad", s))
    ]
    unique_jni_symbols = sorted(grouped)

    total_so_count = len(libraries_summary)
    if total_so_count == 0 and not native_src_files:
        native_status = "no_native_jni_surface"
        native_note = (
            "Pure-Java / non-native archive (0 .so entries, elf64_count=0) and no --native-src provided; "
            "no JNI-to-NAPI migration findings triggered."
        )
    elif not unique_jni_symbols and not any(f["rule_id"].startswith("HM2") for f in findings):
        if elf64_count == 0 and total_so_count == 0:
            native_status = "napi_ready"
            native_note = (
                f"Archive has 0 .so entries (elf64_count=0); scanned {len(native_src_files)} C/C++ source file(s) "
                "with zero legacy JNI findings."
            )
        else:
            native_status = "no_jni_symbols_detected"
            native_note = (
                f"Inspected {total_so_count} .so file(s) (elf64_count={elf64_count}, elf32_count={elf32_count}) "
                "with 0 exported JNI_OnLoad/Java_* symbols."
            )
    else:
        native_status = "jni_migration_required"
        native_note = (
            f"Detected {len(unique_jni_symbols)} unique JNI symbol(s) across {total_so_count} .so binary(ies) "
            f"(elf64_count={elf64_count}) and {len(native_src_files)} C/C++ source file(s)."
        )

    should_emit_napi_stub = bool(unique_jni_symbols or native_src_files)

    native_audit = {
        "status": native_status,
        "note": native_note,
        "total_so_count": total_so_count,
        "elf64_count": elf64_count,
        "elf32_count": elf32_count,
        "abis": sorted({lib["abi"] for lib in libraries_summary}),
        "unique_jni_symbol_count": len(unique_jni_symbols),
        "unique_jni_symbols": unique_jni_symbols,
        "libraries": libraries_summary,
        "native_src": {
            "provided": native_src is not None,
            "name": native_src_name,
            "scanned_files": [rel for rel, _ in native_src_files],
            "scanned_file_count": len(native_src_files),
        },
        "jni_to_napi_mapping": jni_to_napi_mapping,
    }
    return native_audit, findings, should_emit_napi_stub


def _render_harmony_index_uts(archive_scan: dict[str, Any], native_audit: dict[str, Any]) -> str:
    filename = redact_text(archive_scan["filename"])
    pkg = archive_scan["manifest"].get("package") or "com.example.sdk"
    callbacks = archive_scan["inspect_report"].get("callback_interfaces", [])
    has_native = bool(native_audit["unique_jni_symbols"] or native_audit["native_src"]["provided"])

    lines: list[str] = [
        f"// HarmonyOS NEXT ArkTS/UTS Parity Scaffold Draft (HM301)",
        f"// Source archive: {filename} (package: {pkg})",
        "// Generated read-only by aar2uts harmony-audit — compile in DevEco Studio + HBuilderX",
        "// and verify on a physical HarmonyOS NEXT device before release.",
        "",
        "import common from '@kit.AbilityKit'",
        "",
        "export interface HarmonyBridgeResult {",
        "  ok: boolean",
        "  code: number",
        "  message: string",
        "}",
        "",
        "export interface HarmonyEventPayload {",
        "  subscriptionId: number",
        "  eventName: string",
        "  payload: string",
        "}",
        "",
        "export type HarmonyEventCallback = (event: HarmonyEventPayload) => void",
        "",
        "let harmonyContext: common.UIAbilityContext | null = null",
        "let activeSubscriptionId: number = 0",
        "let activeCallback: HarmonyEventCallback | null = null",
        "",
        "/**",
        " * Bind HarmonyOS UIAbilityContext (counterpart to Android UTSAndroid/Context).",
        " * Call once from your Ability/page setup before invoking native or SDK APIs.",
        " */",
        "export function initHarmonyContext(context: common.UIAbilityContext): HarmonyBridgeResult {",
        "  harmonyContext = context",
        "  const result: HarmonyBridgeResult = {",
        "    ok: true,",
        "    code: 0,",
        "    message: 'UIAbilityContext bound'",
        "  }",
        "  return result",
        "}",
        "",
        "/**",
        " * Register a callback with monotonic activeSubscriptionId staleness protection,",
        " * mirroring Android @UTSJS.keepAlive semantics on HarmonyOS NEXT.",
        " * Note: When crossing TaskPool/Worker threads, wrap data models with @Sendable",
        " * or dispatch via napi_create_threadsafe_function onto the ArkTS main loop.",
        " */",
        "export function subscribeHarmonyEvents(callback: HarmonyEventCallback): HarmonyBridgeResult {",
        "  if (harmonyContext === null) {",
        "    const errResult: HarmonyBridgeResult = {",
        "      ok: false,",
        "      code: 1001,",
        "      message: 'UIAbilityContext is not initialized; call initHarmonyContext first'",
        "    }",
        "    return errResult",
        "  }",
        "  const subscriptionId: number = ++activeSubscriptionId",
        "  activeCallback = callback",
        "  const readyEvent: HarmonyEventPayload = {",
        "    subscriptionId: subscriptionId,",
        "    eventName: 'subscribed',",
        "    payload: 'TODO: wire HarmonyOS ArkTS/NAPI event source'",
        "  }",
        "  dispatchIfCurrent(subscriptionId, readyEvent)",
        "  const okResult: HarmonyBridgeResult = {",
        "    ok: true,",
        "    code: 0,",
        "    message: 'subscription registered'",
        "  }",
        "  return okResult",
        "}",
        "",
        "export function dispatchIfCurrent(subscriptionId: number, event: HarmonyEventPayload): void {",
        "  if (subscriptionId !== activeSubscriptionId) {",
        "    return",
        "  }",
        "  if (activeCallback !== null) {",
        "    activeCallback(event)",
        "  }",
        "}",
        "",
        "/**",
        " * Explicit teardown matching Android @UTSJS.keepAlive invalidation & NAPI TSFN release.",
        " */",
        "export function dispose(): HarmonyBridgeResult {",
        "  activeSubscriptionId++",
        "  activeCallback = null",
        "  harmonyContext = null",
    ]
    if has_native:
        lines.append("  // TODO: invoke native NAPI dispose() -> napi_release_threadsafe_function")
    lines.extend([
        "  const result: HarmonyBridgeResult = {",
        "    ok: true,",
        "    code: 0,",
        "    message: 'HarmonyOS bridge disposed'",
        "  }",
        "  return result",
        "}",
    ])

    if callbacks:
        lines.extend([
            "",
            "// Detected Android callback interface(s) from archive bytecode (reference only):",
        ])
        for cb in callbacks:
            lines.append(f"// - {cb['java_name']}")

    lines.append("")
    return "\n".join(lines)


def _render_napi_bridge_stub_cpp(archive_scan: dict[str, Any], native_audit: dict[str, Any]) -> str:
    filename = redact_text(archive_scan["filename"])
    # Deduplicate function bindings by napi_symbol
    fn_bindings: list[dict[str, Any]] = []
    seen_napi: set[str] = set()
    for item in native_audit["jni_to_napi_mapping"]:
        if item["mapping_kind"] != "function_binding":
            continue
        if item["napi_symbol"] in seen_napi:
            continue
        seen_napi.add(item["napi_symbol"])
        fn_bindings.append(item)

    lines: list[str] = [
        "// HarmonyOS NEXT Node-API (NAPI) Bridge Stub Draft (HM302)",
        f"// Source archive: {filename}",
        "// Read-only scaffold skeleton generated by aar2uts harmony-audit.",
        "// Compile with DevEco Studio (HarmonyOS NEXT NDK, CMake, libace_napi.z.so).",
        "",
        '#include "napi/native_api.h"',
        "#include <atomic>",
        "#include <cstring>",
        "#include <string>",
        "",
        "namespace {",
        "",
        "napi_threadsafe_function g_tsfn = nullptr;",
        "std::atomic<uint64_t> g_subscription_id{0};",
        "",
        "struct AsyncPayload {",
        "    uint64_t subscription_id;",
        "    std::string message;",
        "};",
        "",
        "void CallJsCallback(napi_env env, napi_value js_cb, void* /*context*/, void* data) {",
        "    auto* payload = static_cast<AsyncPayload*>(data);",
        "    if (payload == nullptr) {",
        "        return;",
        "    }",
        "    if (env != nullptr && js_cb != nullptr && payload->subscription_id == g_subscription_id.load()) {",
        "        napi_value obj = nullptr;",
        "        napi_create_object(env, &obj);",
        "        napi_value msg_val = nullptr;",
        "        napi_create_string_utf8(env, payload->message.c_str(), payload->message.size(), &msg_val);",
        '        napi_set_named_property(env, obj, "payload", msg_val);',
        "        napi_value global = nullptr;",
        "        napi_get_global(env, &global);",
        "        napi_value argv[1] = { obj };",
        "        napi_call_function(env, global, js_cb, 1, argv, nullptr);",
        "    }",
        "    delete payload;",
        "}",
        "",
        "// Helper: explicit NAPI property extraction (replaces JNI FindClass/GetFieldID/GetMethodID).",
        "std::string ReadNamedStringProperty(napi_env env, napi_value obj, const char* key) {",
        "    napi_value prop = nullptr;",
        "    if (napi_get_named_property(env, obj, key, &prop) != napi_ok || prop == nullptr) {",
        '        return "";',
        "    }",
        "    size_t len = 0;",
        "    if (napi_get_value_string_utf8(env, prop, nullptr, 0, &len) != napi_ok) {",
        '        return "";',
        "    }",
        "    std::string buf(len, '\\0');",
        "    napi_get_value_string_utf8(env, prop, buf.data(), len + 1, &len);",
        "    return buf;",
        "}",
        "",
        "// Register threadsafe callback (replaces JavaVM + AttachCurrentThread + NewGlobalRef).",
        "napi_value NapiRegisterCallback(napi_env env, napi_callback_info info) {",
        "    size_t argc = 1;",
        "    napi_value args[1] = { nullptr };",
        "    napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);",
        "    if (g_tsfn != nullptr) {",
        "        napi_release_threadsafe_function(g_tsfn, napi_tsfn_abort);",
        "        g_tsfn = nullptr;",
        "    }",
        "    g_subscription_id.fetch_add(1);",
        "    napi_value resource_name = nullptr;",
        '    napi_create_string_utf8(env, "aar2uts_harmony_cb", NAPI_AUTO_LENGTH, &resource_name);',
        "    napi_create_threadsafe_function(",
        "        env, args[0], nullptr, resource_name, 0, 1, nullptr, nullptr, nullptr, CallJsCallback, &g_tsfn);",
        "    napi_value ok = nullptr;",
        "    napi_get_boolean(env, g_tsfn != nullptr, &ok);",
        "    return ok;",
        "}",
        "",
        "// Example background worker dispatch using napi_call_threadsafe_function.",
        "void EmitFromWorkerThread(const std::string& message) {",
        "    if (g_tsfn == nullptr) {",
        "        return;",
        "    }",
        "    auto* payload = new AsyncPayload{ g_subscription_id.load(), message };",
        "    if (napi_call_threadsafe_function(g_tsfn, payload, napi_tsfn_nonblocking) != napi_ok) {",
        "        delete payload;",
        "    }",
        "}",
        "",
        "// Explicit teardown to prevent UAF crashes on Ability/page destroy.",
        "napi_value NapiDispose(napi_env env, napi_callback_info /*info*/) {",
        "    g_subscription_id.fetch_add(1);",
        "    if (g_tsfn != nullptr) {",
        "        napi_release_threadsafe_function(g_tsfn, napi_tsfn_abort);",
        "        g_tsfn = nullptr;",
        "    }",
        "    napi_value undef = nullptr;",
        "    napi_get_undefined(env, &undef);",
        "    return undef;",
        "}",
        "",
    ]

    for item in fn_bindings:
        lines.extend([
            f"// 1-to-1 migration stub for Android JNI symbol: {item['jni_symbol']}",
            f"napi_value {item['napi_symbol']}(napi_env env, napi_callback_info info) {{",
            "    size_t argc = 1;",
            "    napi_value args[1] = { nullptr };",
            "    napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);",
            "    // TODO: extract inputs via ReadNamedStringProperty / napi_get_value_* and port native logic.",
            "    napi_value result = nullptr;",
            "    napi_create_object(env, &result);",
            "    napi_value ok = nullptr;",
            "    napi_get_boolean(env, true, &ok);",
            '    napi_set_named_property(env, result, "ok", ok);',
            "    return result;",
            "}",
            "",
        ])

    lines.extend([
        "EXTERN_C_START",
        "static napi_value Init(napi_env env, napi_value exports) {",
        "    napi_property_descriptor desc[] = {",
        '        { "registerCallback", nullptr, NapiRegisterCallback, nullptr, nullptr, nullptr, napi_default, nullptr },',
        '        { "dispose", nullptr, NapiDispose, nullptr, nullptr, nullptr, napi_default, nullptr },',
    ])
    for item in fn_bindings:
        lines.append(
            f'        {{ "{item["js_export"]}", nullptr, {item["napi_symbol"]}, nullptr, nullptr, nullptr, napi_default, nullptr }},'
        )
    lines.extend([
        "    };",
        "    napi_define_properties(env, exports, sizeof(desc) / sizeof(desc[0]), desc);",
        "    return exports;",
        "}",
        "EXTERN_C_END",
        "",
        "static napi_module g_harmony_module = {",
        "    1,",
        "    0,",
        "    nullptr,",
        "    Init,",
        '    "harmony_bridge_stub",',
        "    nullptr,",
        "    { 0 },",
        "};",
        "",
        'extern "C" __attribute__((constructor)) void RegisterHarmonyBridgeStubModule(void) {',
        "    napi_module_register(&g_harmony_module);",
        "}",
        "",
        "}  // namespace",
        "",
    ])
    return "\n".join(lines)


def _render_harmony_readme(
    report: dict[str, Any],
    *,
    emitted_napi_stub: bool,
) -> str:
    lines: list[str] = [
        "# HarmonyOS NEXT Migration Scaffold Draft",
        "",
        f"- **Tool**: `aar2uts {report['tool_version']}` (`harmony-audit`)",
        f"- **Source Archive**: `{report['inputs']['archive']['filename']}` (`{report['inputs']['archive']['sha256'][:16]}...`)",
        f"- **Audit Verdict**: `{report['status'].upper()}` (`exit_code={report['exit_code']}`, `fail_on={report['fail_on']}`)",
        "",
        "## Honest Scope Boundary",
        "",
        "> **Static audit & scaffold draft only.** `aar2uts harmony-audit` runs offline with Python 3.11+ standard library only.",
        "> It does **not** compile ArkTS/UTS code, link HarmonyOS `libace_napi.z.so` libraries, invoke DevEco Studio / HBuilderX,",
        "> or execute on a HarmonyOS NEXT emulator or physical device.",
        "> Every generated file under `harmony-scaffold/` is a read-only starting draft that requires:",
        "> 1. Manual review and completion of business logic and types.",
        "> 2. Native CMake/NDK compilation in **DevEco Studio** (if NAPI C++ bindings are used).",
        "> 3. `app-harmony` UTS plugin compilation in **HBuilderX**.",
        "> 4. Functional, concurrency, and teardown verification on a **physical HarmonyOS NEXT device**.",
        "",
        "## Emitted Scaffold Artifacts",
        "",
        "- `utssdk/app-harmony/index.uts` (`HM301`): Strictly typed ArkTS/UTS parity draft with `common.UIAbilityContext` binding, `activeSubscriptionId` staleness guard, and `dispose()` teardown.",
    ]
    if emitted_napi_stub:
        lines.append(
            "- `utssdk/app-harmony/napi_bridge_stub.cpp` (`HM302`): Node-API C++ bridge skeleton with 1-to-1 JNI->NAPI function stubs, `napi_module_register` / `napi_define_properties`, and `napi_create_threadsafe_function` / `napi_release_threadsafe_function` teardown."
        )
    else:
        lines.append(
            "- `napi_bridge_stub.cpp` omitted: no exported JNI symbols in `.so` binaries and no `--native-src` C/C++ sources were provided."
        )
    lines.extend([
        "- `README-harmony-migration.md` (`HM303`): Migration checklist and honest verification boundaries.",
        "",
        "## Next Steps",
        "",
        "1. Review `../report.md` or `../report.html` for all `HM1xx` (ArkTS/UTS) and `HM2xx` (JNI->NAPI) findings.",
        "2. Copy reviewed files into your plugin's `utssdk/app-harmony/` directory (your original `--plugin-dir` and `--native-src` were never modified).",
        "3. Validate compilation and lifecycle teardown (`initHarmonyContext` -> subscribe -> `dispose`) in DevEco Studio + HBuilderX on a physical HarmonyOS NEXT device.",
        "",
    ])
    return "\n".join(lines)


def _md_cell(value: Any) -> str:
    return str(value).replace("\r", " ").replace("\n", " ").replace("|", "\\|").replace("`", "'")


def render_harmony_text(report: dict[str, Any]) -> str:
    """Render concise redacted terminal text summary for `harmony-audit --format text`."""
    verdict = "PASS" if report["status"] == "pass" else "FAIL"
    summary = report["summary"]
    arch = report["inputs"]["archive"]
    nat = report["native_audit"]
    uts = report["uts_audit"]

    lines: list[str] = [
        f"aar2uts {report['tool_version']} | HarmonyOS NEXT NAPI & UTS Parity Gate",
        f"Verdict: {verdict} (status={report['status']}, exit_code={report['exit_code']}, fail_on={report['fail_on']})",
        f"Archive: {arch['filename']} ({arch['archive_type']}, {arch['size_bytes']} bytes, sha256={arch['sha256'][:16]}...)",
        (
            f"Native:  status={nat['status']}, so={nat['total_so_count']} "
            f"(elf64={nat['elf64_count']}, elf32={nat['elf32_count']}), "
            f"jni_symbols={nat['unique_jni_symbol_count']}, "
            f"cpp_files={nat['native_src']['scanned_file_count']}"
        ),
        (
            f"UTS:     provided={uts['provided']}, files={uts['scanned_file_count']}, "
            f"app-harmony={uts['has_app_harmony']}, UIAbilityContext={uts['has_uiability_context']}"
        ),
        (
            f"Summary: total={summary['total_findings']}, blocking={summary['blocking_count']} "
            f"(high={summary['by_severity']['high']}, medium={summary['by_severity']['medium']}, "
            f"low={summary['by_severity']['low']})"
        ),
    ]

    if report["findings"]:
        lines.append("")
        lines.append("Findings:")
        for item in report["findings"]:
            loc = f"{item['location']}:{item['line']}" if item["line"] is not None else item["location"]
            blk = "BLOCKING" if item["blocking"] else "ADVISORY"
            lines.append(
                f"  [{item['rule_id']}][{item['severity'].upper()}][{blk}] {loc} ({item['symbol']}): {item['message']}"
            )
    else:
        lines.append("")
        lines.append("Findings: none (0 HM1xx/HM2xx parity blockers detected).")

    if nat["jni_to_napi_mapping"]:
        lines.append("")
        lines.append("1-to-1 JNI -> HarmonyOS Node-API Mapping:")
        for m in nat["jni_to_napi_mapping"]:
            lines.append(
                f"  {m['jni_symbol']}  -->  {m['napi_symbol']} "
                f"({m['napi_registration']}, js='{m['js_export']}', src={m['source']})"
            )

    if report["scaffold"]["emitted"]:
        lines.append("")
        lines.append(f"Scaffold & Reports Emitted ({len(report['scaffold']['files'])} files):")
        for fpath in report["scaffold"]["files"]:
            lines.append(f"  - {fpath}")

    lines.append("")
    lines.append(
        "Boundary: Static audit & scaffold draft only (offline stdlib); verify in DevEco Studio, "
        "HBuilderX, and on a physical HarmonyOS NEXT device."
    )
    return redact_text("\n".join(lines))


def _render_harmony_markdown(report: dict[str, Any]) -> str:
    verdict = "PASS" if report["status"] == "pass" else "FAIL"
    arch = report["inputs"]["archive"]
    summary = report["summary"]
    nat = report["native_audit"]
    uts = report["uts_audit"]

    lines: list[str] = [
        "# HarmonyOS NEXT NAPI & UTS Parity Audit Report",
        "",
        f"**Verdict:** `{verdict}` (`status={report['status']}`, `exit_code={report['exit_code']}`, `fail_on={report['fail_on']}`)",
        "",
        "## Audit Scope",
        "",
        "| Input | Details |",
        "| --- | --- |",
        f"| Archive | `{_md_cell(arch['filename'])}` (`{arch['archive_type']}`, {arch['size_bytes']} bytes, SHA-256 `{arch['sha256'][:16]}...`) |",
        f"| Native ELF & C/C++ | `{nat['status']}` (`so={nat['total_so_count']}`, `elf64={nat['elf64_count']}`, `jni_symbols={nat['unique_jni_symbol_count']}`, `cpp_files={nat['native_src']['scanned_file_count']}`) |",
        f"| UTS Plugin (`--plugin-dir`) | `provided={uts['provided']}`, `files={uts['scanned_file_count']}`, `app-harmony={uts['has_app_harmony']}`, `UIAbilityContext={uts['has_uiability_context']}` |",
        f"| Findings | `total={summary['total_findings']}`, `blocking={summary['blocking_count']}` (`high={summary['by_severity']['high']}`, `medium={summary['by_severity']['medium']}`, `low={summary['by_severity']['low']}`) |",
        "",
        "## Findings (`HM1xx` ArkTS/UTS & `HM2xx` JNI -> NAPI)",
        "",
    ]

    if not report["findings"]:
        lines.append("No HarmonyOS NEXT ArkTS/UTS or JNI->NAPI migration findings detected.")
    else:
        lines.extend([
            "| Rule | Severity | Blocking | Location | Symbol | Message | Recommendation |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ])
        for f in report["findings"]:
            loc = f"{f['location']}:{f['line']}" if f["line"] is not None else f["location"]
            lines.append(
                f"| `{f['rule_id']}` | `{f['severity']}` | `{str(f['blocking']).lower()}` | "
                f"`{_md_cell(loc)}` | `{_md_cell(f['symbol'])}` | {_md_cell(f['message'])} | {_md_cell(f['recommendation'])} |"
            )

    lines.extend(["", "## Deterministic 1-to-1 JNI -> HarmonyOS Node-API Mapping", ""])
    if not nat["jni_to_napi_mapping"]:
        lines.append(f"No JNI symbols detected (`{nat['note']}`).")
    else:
        lines.extend([
            "| Android JNI Symbol | Source | HarmonyOS NAPI Symbol | JS Export | Registration API |",
            "| --- | --- | --- | --- | --- |",
        ])
        for m in nat["jni_to_napi_mapping"]:
            lines.append(
                f"| `{_md_cell(m['jni_symbol'])}` | `{_md_cell(m['source'])}` | "
                f"`{_md_cell(m['napi_symbol'])}` | `{_md_cell(m['js_export'])}` | `{_md_cell(m['napi_registration'])}` |"
            )

    lines.extend(["", "## `HM3xx` Read-Only Scaffold & Artifacts", ""])
    if report["scaffold"]["emitted"]:
        for rel in report["scaffold"]["files"]:
            lines.append(f"- `{_md_cell(rel)}`")
    else:
        lines.append("- Read-only audit mode (`--out` not specified); zero files written.")

    lines.extend(["", "## Provenance & Honest Boundaries", ""])
    for note in report["provenance"]["notes"]:
        lines.append(f"- {_md_cell(note)}")
    lines.append("")
    return redact_text("\n".join(lines))


def _esc(value: Any) -> str:
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=True)
    return html.escape(redact_text(text), quote=True)


def _render_harmony_html(report: dict[str, Any]) -> str:
    """Render zero-script CSP-hardened (`script-src 'none'`) HTML report."""
    is_pass = report["status"] == "pass"
    badge_cls = "status-pass" if is_pass else "status-fail"
    badge_txt = "PASS" if is_pass else "FAIL"
    arch = report["inputs"]["archive"]
    summary = report["summary"]
    nat = report["native_audit"]
    uts = report["uts_audit"]

    finding_rows = "".join(
        "<tr>"
        f"<td><code>{_esc(f['rule_id'])}</code></td>"
        f"<td><span class='pill pill-{_esc(f['severity'])}'>{_esc(f['severity'].upper())}</span></td>"
        f"<td><code>{_esc('yes' if f['blocking'] else 'no')}</code></td>"
        f"<td><code>{_esc(f['location'] + (':' + str(f['line']) if f['line'] is not None else ''))}</code></td>"
        f"<td><code>{_esc(f['symbol'])}</code></td>"
        f"<td>{_esc(f['message'])}<div class='small'><strong>Fix:</strong> {_esc(f['recommendation'])}</div></td>"
        "</tr>"
        for f in report["findings"]
    )
    findings_section = (
        "<div class='table-wrap'><table><thead><tr>"
        "<th>Rule</th><th>Severity</th><th>Blocking</th><th>Location</th><th>Symbol</th><th>Details &amp; Recommendation</th>"
        f"</tr></thead><tbody>{finding_rows}</tbody></table></div>"
        if finding_rows
        else "<p class='muted'>No HarmonyOS NEXT ArkTS/UTS or JNI-&gt;NAPI migration findings detected.</p>"
    )

    mapping_rows = "".join(
        "<tr>"
        f"<td><code>{_esc(m['jni_symbol'])}</code></td>"
        f"<td><code>{_esc(m['source'])}</code></td>"
        f"<td><code>{_esc(m['napi_symbol'])}</code></td>"
        f"<td><code>{_esc(m['js_export'])}</code></td>"
        f"<td><code>{_esc(m['napi_registration'])}</code></td>"
        "</tr>"
        for m in nat["jni_to_napi_mapping"]
    )
    mapping_section = (
        "<div class='table-wrap'><table><thead><tr>"
        "<th>Android JNI Symbol</th><th>Source</th><th>HarmonyOS NAPI Symbol</th><th>JS Export</th><th>Registration</th>"
        f"</tr></thead><tbody>{mapping_rows}</tbody></table></div>"
        if mapping_rows
        else f"<p class='muted'>{_esc(nat['note'])}</p>"
    )

    scaffold_items = "".join(f"<li><code>{_esc(path)}</code></li>" for path in report["scaffold"]["files"])
    notes_html = "".join(f"<li>{_esc(note)}</li>" for note in report["provenance"]["notes"])

    return redact_text(
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<meta http-equiv='Content-Security-Policy' content=\"{HARMONY_HTML_CSP}\">"
        f"<title>aar2uts harmony-audit · {_esc(arch['filename'])}</title><style>"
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
        ".pill-high{background:#fee2e2;color:#991b1b}.pill-medium{background:#fef3c7;color:#92400e}.pill-low{background:#e0f2fe;color:#075985}"
        ".table-wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:13px}"
        "th,td{border:1px solid #dce3eb;padding:9px 10px;text-align:left;vertical-align:top;overflow-wrap:anywhere}"
        "th{background:#eef3f8}tbody tr:nth-child(even){background:#f8fafc}"
        "code{font-family:ui-monospace,Consolas,monospace;font-size:92%}"
        ".banner{margin:16px 0;padding:14px 18px;border-radius:10px;border-left:5px solid #0f766e;background:#f0fdfa;color:#134e4a}"
        "</style></head><body><main>"
        f"<header><h1>aar2uts harmony-audit</h1><div class='small'>HarmonyOS NEXT NAPI &amp; UTS Parity Gate · aar2uts {_esc(report['tool_version'])}</div></header>"
        "<section class='banner'><strong>Static Audit &amp; Read-Only Scaffold Draft Only</strong>: "
        "Offline Python 3.11+ stdlib analysis. Host paths and secret prefixes are redacted. "
        "Requires DevEco Studio + HBuilderX compilation and physical HarmonyOS NEXT device validation.</section>"
        "<section class='grid'>"
        f"<div class='card'><div class='label'>Verdict</div><div class='value'><span class='status-badge {badge_cls}'>{badge_txt}</span></div><div class='small'>exit_code={_esc(str(report['exit_code']))} · fail_on={_esc(report['fail_on'])}</div></div>"
        f"<div class='card'><div class='label'>Archive</div><div class='value'><code>{_esc(arch['filename'])}</code></div><div class='small'>{_esc(arch['sha256'][:16])}...</div></div>"
        f"<div class='card'><div class='label'>Findings</div><div class='value'>{_esc(str(summary['blocking_count']))} blocking / {_esc(str(summary['total_findings']))} total</div><div class='small'>high={_esc(str(summary['by_severity']['high']))} · med={_esc(str(summary['by_severity']['medium']))} · low={_esc(str(summary['by_severity']['low']))}</div></div>"
        f"<div class='card'><div class='label'>Native Surface</div><div class='value'><code>{_esc(nat['status'])}</code></div><div class='small'>so={_esc(str(nat['total_so_count']))} · elf64={_esc(str(nat['elf64_count']))} · jni={_esc(str(nat['unique_jni_symbol_count']))}</div></div>"
        f"<div class='card'><div class='label'>UTS Plugin</div><div class='value'>{_esc(str(uts['scanned_file_count']))} file(s)</div><div class='small'>app-harmony={_esc(str(uts['has_app_harmony']).lower())} · UIAbilityContext={_esc(str(uts['has_uiability_context']).lower())}</div></div>"
        "</section>"
        "<h2>Audit Findings (<code>HM1xx</code> / <code>HM2xx</code>)</h2>"
        f"{findings_section}"
        "<h2>Deterministic 1-to-1 JNI -&gt; HarmonyOS Node-API Mapping</h2>"
        f"{mapping_section}"
        "<h2><code>HM3xx</code> Scaffold &amp; Emitted Artifacts</h2>"
        f"{('<ul>' + scaffold_items + '</ul>') if scaffold_items else '<p class=muted>Read-only mode (no files emitted).</p>'}"
        "<h2>Provenance &amp; Scope Boundaries</h2>"
        f"<ul>{notes_html}</ul>"
        "</main></body></html>\n"
    )


def _compute_harmony_bundle(
    archive_path: str | Path,
    *,
    plugin_dir: str | Path | None = None,
    native_src: str | Path | None = None,
    fail_on: str = "high",
    emit_scaffold: bool = False,
) -> tuple[dict[str, Any], dict[str, str]]:
    if fail_on not in SEVERITY_RANK:
        raise Aar2UtsError(E_ARGUMENT, f"Invalid --fail-on value {fail_on!r}; expected high, medium, or low.")

    try:
        archive_scan = scan_archive_for_upgrade(archive_path)
    except Aar2UtsError as err:
        raise Aar2UtsError(
            err.code,
            redact_text(err.message),
            path=redact_text(err.path) if err.path is not None else None,
            exit_code=err.exit_code,
        ) from err

    uts_audit, uts_findings = _audit_uts_plugin(plugin_dir, fail_on=fail_on)
    native_audit, native_findings, should_emit_napi_stub = _audit_native_and_jni(
        archive_scan,
        native_src,
        fail_on=fail_on,
    )

    all_findings = sorted(
        [*uts_findings, *native_findings],
        key=lambda item: (
            -SEVERITY_RANK[item["severity"]],
            item["rule_id"],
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
        for code in ("HM101", "HM102", "HM103", "HM201", "HM202", "HM203")
    }

    status = "fail" if blocking_count > 0 else "pass"
    exit_code = 1 if blocking_count > 0 else 0

    scaffold_files: list[str] = []
    if emit_scaffold:
        scaffold_files = [
            "report.json",
            "report.md",
            "report.html",
            "harmony-scaffold/utssdk/app-harmony/index.uts",
        ]
        if should_emit_napi_stub:
            scaffold_files.append("harmony-scaffold/utssdk/app-harmony/napi_bridge_stub.cpp")
        scaffold_files.append("harmony-scaffold/README-harmony-migration.md")

    report: dict[str, Any] = {
        "schema_version": 1,
        "tool": "aar2uts",
        "tool_version": __version__,
        "command": "harmony-audit",
        "status": status,
        "exit_code": exit_code,
        "fail_on": fail_on,
        "inputs": {
            "archive": {
                "filename": redact_text(archive_scan["filename"]),
                "archive_type": archive_scan["archive_type"],
                "size_bytes": archive_scan["size_bytes"],
                "sha256": archive_scan["sha256"],
                "manifest_package": archive_scan["manifest"].get("package"),
            },
            "plugin_dir": {
                "provided": uts_audit["provided"],
                "name": uts_audit["name"],
                "scanned_file_count": uts_audit["scanned_file_count"],
                "has_app_harmony": uts_audit["has_app_harmony"],
            },
            "native_src": {
                "provided": native_audit["native_src"]["provided"],
                "name": native_audit["native_src"]["name"],
                "scanned_file_count": native_audit["native_src"]["scanned_file_count"],
            },
        },
        "summary": {
            "total_findings": len(all_findings),
            "blocking_count": blocking_count,
            "by_severity": by_severity,
            "by_rule": by_rule,
            "jni_symbol_count": native_audit["unique_jni_symbol_count"],
            "elf64_count": native_audit["elf64_count"],
            "elf32_count": native_audit["elf32_count"],
            "total_so_count": native_audit["total_so_count"],
            "native_status": native_audit["status"],
        },
        "uts_audit": uts_audit,
        "native_audit": native_audit,
        "findings": all_findings,
        "scaffold": {
            "emitted": emit_scaffold,
            "files": scaffold_files,
            "napi_stub_emitted": bool(emit_scaffold and should_emit_napi_stub),
            "rules": [
                "HM301: Typed ArkTS/UTS app-harmony/index.uts parity draft (UIAbilityContext + activeSubscriptionId + dispose)",
                "HM302: Node-API C++ napi_bridge_stub.cpp skeleton (when JNI symbols or native sources exist)",
                "HM303: Honest README-harmony-migration.md verification boundaries",
            ],
        },
        "provenance": {
            "analysis": "static_harmony_parity_audit",
            "device_verified": False,
            "deveco_compiled": False,
            "hbuilderx_compiled": False,
            "inputs_modified": False,
            "redacted": True,
            "notes": [
                "Static analysis and scaffold draft generation only (pure Python 3.11+ stdlib, offline).",
                "Input archive, --plugin-dir, and --native-src are inspected strictly read-only and never mutated.",
                "Host user paths (<USER_HOME>) and common secret prefixes (<REDACTED_SECRET>) are redacted automatically.",
                "Passing static audit or emitting harmony-scaffold/ does not verify DevEco Studio NAPI compilation, HBuilderX app-harmony packaging, or physical HarmonyOS NEXT device execution.",
            ],
        },
    }

    report = redact_value(report)

    files: dict[str, str] = {}
    if emit_scaffold:
        files["report.json"] = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
        files["report.md"] = _render_harmony_markdown(report)
        files["report.html"] = _render_harmony_html(report)
        files["harmony-scaffold/utssdk/app-harmony/index.uts"] = redact_text(
            _render_harmony_index_uts(archive_scan, native_audit)
        )
        if should_emit_napi_stub:
            files["harmony-scaffold/utssdk/app-harmony/napi_bridge_stub.cpp"] = redact_text(
                _render_napi_bridge_stub_cpp(archive_scan, native_audit)
            )
        files["harmony-scaffold/README-harmony-migration.md"] = redact_text(
            _render_harmony_readme(report, emitted_napi_stub=should_emit_napi_stub)
        )

    return report, files


def audit_harmony_parity(
    archive_path: str | Path,
    *,
    plugin_dir: str | Path | None = None,
    native_src: str | Path | None = None,
    fail_on: str = "high",
) -> dict[str, Any]:
    """Run strictly read-only HarmonyOS NEXT NAPI & UTS parity audit in memory (zero files written)."""
    report, _ = _compute_harmony_bundle(
        archive_path,
        plugin_dir=plugin_dir,
        native_src=native_src,
        fail_on=fail_on,
        emit_scaffold=False,
    )
    return report


def run_harmony_audit_to_dir(
    archive_path: str | Path,
    *,
    plugin_dir: str | Path | None = None,
    native_src: str | Path | None = None,
    output_dir: str | Path | None = None,
    fail_on: str = "high",
) -> dict[str, Any]:
    """Run HarmonyOS NEXT parity audit, optionally writing create-only reports & scaffold to output_dir."""
    if output_dir is None:
        return audit_harmony_parity(
            archive_path,
            plugin_dir=plugin_dir,
            native_src=native_src,
            fail_on=fail_on,
        )

    try:
        out_path = _validate_upgrade_out_dir(output_dir)
    except Aar2UtsError as err:
        raise Aar2UtsError(
            err.code,
            redact_text(err.message),
            path=redact_text(err.path) if err.path is not None else None,
            exit_code=err.exit_code,
        ) from err

    out_resolved = out_path.resolve()
    if plugin_dir is not None:
        plugin_root = _validate_dir_arg(plugin_dir, flag_name="--plugin-dir").resolve()
        if out_resolved.is_relative_to(plugin_root):
            raise Aar2UtsError(
                E_ARGUMENT,
                "Audit --out directory must be outside the read-only --plugin-dir.",
            )
    if native_src is not None:
        native_root = _validate_dir_arg(native_src, flag_name="--native-src").resolve()
        if out_resolved.is_relative_to(native_root):
            raise Aar2UtsError(
                E_ARGUMENT,
                "Audit --out directory must be outside the read-only --native-src.",
            )

    report, files = _compute_harmony_bundle(
        archive_path,
        plugin_dir=plugin_dir,
        native_src=native_src,
        fail_on=fail_on,
        emit_scaffold=True,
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
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open("x", encoding="utf-8", newline="\n") as fh:
                fh.write(content)
    except OSError as exc:
        raise Aar2UtsError(
            E_IO,
            redact_text(f"Failed while writing harmony-audit artifacts to {out_path}: {exc}"),
            path=redact_text(str(out_path)),
        ) from exc

    return report
