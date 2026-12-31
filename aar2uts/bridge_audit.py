"""Offline static security & compliance gate for Android WebView, DeepLink, and uni-app H5<->UTS bridges.

Pure Python 3.11+ standard library only. Strictly read-only on the scanned
project/plugin directory, refuses symlinks, auto-redacts host user home paths
(<USER_HOME>) and secret token prefixes (<REDACTED_SECRET>), enforces a
create-only --out contract, emits zero-script CSP HTML with an inline pure-SVG
Bridge Attack Surface card, and honors the 3-state CLI exit contract:
  0 = pass (zero blocking findings)
  1 = blocked findings (BR101-BR302)
  2 = error / invalid input / symlink refusal / existing --out

Rule families:
  BR1xx — WebView & JavascriptInterface Bridge Hardening (BR101, BR102)
  BR2xx — Intent Redirection & DeepLink / Component Hijacking (BR201, BR202)
  BR3xx — uni-app H5<->UTS Data Exposure, Path Traversal & Config Compliance (BR301, BR302)
"""

from __future__ import annotations

import html
import io
import json
from pathlib import Path
import re
from typing import Any
import xml.etree.ElementTree as ET
from zipfile import BadZipFile, ZipFile
import zlib

from . import __version__
from .audit16k import _check_json_nesting
from .classfile import ClassParseError, inspect_class_bridge_surface
from .errors import Aar2UtsError, E_ARCHIVE, E_ARGUMENT, E_IO, E_NOT_FOUND, E_OUTPUT_EXISTS, E_PARSE
from .harmony_audit import _strip_comments_and_mask_strings, redact_text, redact_value
from .manifest import _get_attr, _parse_bool_or_none, _resolve_component_name
from .parser import MAX_ARCHIVE_BYTES, _validate_archive_entries
from .upgrade import _validate_upgrade_out_dir
from .uts_parity import _parse_json5_object

MAX_SOURCE_FILE_BYTES = 4 * 1024 * 1024
MAX_SOURCE_FILES = 1000
MAX_ARCHIVES = 64

BRIDGE_HTML_CSP = (
    "default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; "
    "base-uri 'none'; form-action 'none'"
)

SEVERITY_RANK: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
}

RULE_IDS: tuple[str, ...] = ("BR101", "BR102", "BR201", "BR202", "BR301", "BR302")

SOURCE_EXTENSIONS = frozenset({".kt", ".java", ".uts", ".ts"})
ARCHIVE_EXTENSIONS = frozenset({".aar", ".jar"})
SKIP_DIRS = frozenset({".git", "__pycache__", "node_modules", ".gradle", "build", "dist", "unpackage"})

OVERBROAD_PERMISSIONS: dict[str, tuple[str, str]] = {
    "android.permission.MANAGE_EXTERNAL_STORAGE": (
        "high",
        "All-files storage access widens H5/native exfiltration blast radius; prefer scoped storage or document picker.",
    ),
    "android.permission.REQUEST_INSTALL_PACKAGES": (
        "high",
        "APK install permission allows arbitrary side-loading if a bridge or deep link is hijacked.",
    ),
    "android.permission.READ_PRIVILEGED_PHONE_STATE": (
        "high",
        "Privileged telephony identifier access should not be declared by standard plugins or apps.",
    ),
    "android.permission.READ_PHONE_STATE": (
        "medium",
        "Grants access to sensitive telephony state/device identifiers; minimize or document strict runtime consent justification.",
    ),
    "android.permission.QUERY_ALL_PACKAGES": (
        "medium",
        "Broad package visibility violates Play/store least-privilege unless justified by a core discovery workflow.",
    ),
    "android.permission.SYSTEM_ALERT_WINDOW": (
        "medium",
        "Overlay permission enables tapjacking surfaces if exposed to untrusted web or intent triggers.",
    ),
}

# BR101 patterns (WebView settings & SSL bypass)
_ALLOW_FILE_URLS_RE = re.compile(
    r"(?:\bsetAllowFileAccessFromFileURLs\s*\(\s*true\s*\)|\ballowFileAccessFromFileURLs\s*=\s*true\b)"
)
_ALLOW_UNIVERSAL_URLS_RE = re.compile(
    r"(?:\bsetAllowUniversalAccessFromFileURLs\s*\(\s*true\s*\)|\ballowUniversalAccessFromFileURLs\s*=\s*true\b)"
)
_MIXED_CONTENT_ALWAYS_RE = re.compile(
    r"(?:\bsetMixedContentMode\s*\([^)]*MIXED_CONTENT_ALWAYS_ALLOW\b|"
    r"\bmixedContentMode\s*=\s*(?:WebSettings\.)?MIXED_CONTENT_ALWAYS_ALLOW\b)"
)
_SSL_ERROR_HANDLER_DECL_RE = re.compile(r"\bonReceivedSslError\s*\(")
_SSL_PROCEED_RE = re.compile(r"\b(?:handler|sslErrorHandler|\w*[Hh]andler)\s*(?:\?\.|\.)\s*proceed\s*\(\s*\)")

# BR102 patterns (@JavascriptInterface)
_JS_INTERFACE_ANNOT_RE = re.compile(r"@JavascriptInterface\b")
_METHOD_HEADER_RE = re.compile(
    r"(?:\bfun\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(|"
    r"\b(?:public|private|protected|static|final|synchronized|\s)*[A-Za-z0-9_<>,\[\].?]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\()"
)
_JS_RISKY_SINKS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Runtime.exec", re.compile(r"\bRuntime\.getRuntime\s*\(\s*\)\s*\.exec\s*\(|\bRuntime\.exec\s*\(")),
    ("ProcessBuilder", re.compile(r"\bProcessBuilder\b")),
    ("File", re.compile(r"\b(?:java\.io\.)?File\s*\(")),
    ("FileInputStream", re.compile(r"\bFileInputStream\s*\(")),
    ("FileOutputStream", re.compile(r"\bFileOutputStream\s*\(")),
    ("ContentResolver", re.compile(r"\b(?:ContentResolver|contentResolver|getContentResolver\s*\()")),
    ("ClipboardManager", re.compile(r"\b(?:ClipboardManager|clipboardManager|CLIPBOARD_SERVICE)\b")),
    ("SharedPreferences", re.compile(r"\b(?:SharedPreferences|getSharedPreferences\s*\()")),
)
_ORIGIN_ALLOWLIST_GUARD_RE = re.compile(
    r"\b(?:ALLOWED_ORIGINS|ALLOWLIST|allowlist|allowList|whitelist|trustedHosts|trustedOrigins|"
    r"isAllowedOrigin|verifyOrigin|checkOrigin|validateOrigin|originAllowed|allowedHosts|"
    r"originMatchesAllowlist|isTrustedOrigin)\b",
    re.IGNORECASE,
)

# BR201 patterns (Intent redirection)
_INTENT_PARSE_URI_RE = re.compile(r"\bIntent\.parseUri\s*\(")
_PARCELABLE_EXTRA_RE = re.compile(
    r"\bget(?:Intent\s*\(\s*\)\s*\.)?ParcelableExtra(?:<[^>]*Intent[^>]*>)?\s*\(|"
    r"\bintent(?:\?\.)?\.getParcelableExtra\b|"
    r"\bgetIntent\s*\(\s*\)\s*(?:\?\.)?\.getExtras\s*\("
)
_INTENT_SINK_RE = re.compile(
    r"\b(?:startActivity|startActivityForResult|startService|startForegroundService|"
    r"sendBroadcast|sendOrderedBroadcast)\s*\("
)
_INTENT_CLEAR_COMPONENT_RE = re.compile(
    r"(?:\bsetComponent\s*\(\s*null\s*\)|\.component\s*=\s*null\b)"
)
_INTENT_CLEAR_SELECTOR_RE = re.compile(
    r"(?:\bsetSelector\s*\(\s*null\s*\)|\.selector\s*=\s*null\b)"
)
_INTENT_RESOLVE_RE = re.compile(r"\bresolveActivity\s*\(")
_INTENT_ALLOWLIST_RE = re.compile(
    r"\b(?:ALLOWED_PACKAGES|ALLOWED_ACTIVITIES|ALLOWED_COMPONENTS|allowlist|allowList|trustedPackages|"
    r"isAllowedPackage|isAllowedComponent|verifyTarget|packageName\s*==|packageName\s*in\b|equals\s*\()",
    re.IGNORECASE,
)

# BR301 patterns (uni-app H5<->UTS data exposure, path traversal, reflection)
_SENSITIVE_DATA_APIS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("IMEI", re.compile(r"\b(?:getImei|getMeid|getDeviceId|IMEI)\b")),
    ("OAID", re.compile(r"\b(?:getOAID|getOaid|OAID)\b")),
    ("MAC", re.compile(r"\b(?:getMacAddress|macAddress)\b")),
    ("ANDROID_ID", re.compile(r"\bANDROID_ID\b")),
    ("Contacts", re.compile(r"\bContactsContract\b")),
    ("Clipboard", re.compile(r"\b(?:ClipboardManager|getPrimaryClip|primaryClip)\b")),
)
_PRIVACY_CONSENT_GUARD_RE = re.compile(
    r"\b(?:hasPrivacyConsent|isPrivacyAgreed|privacyAgreed|userConsentAgreed|requireUserConsent|"
    r"checkSelfPermission|requestSystemPermission|hasPermission|consentGranted)\b",
    re.IGNORECASE,
)
_FILE_IO_RE = re.compile(
    r"\b(?:FileInputStream|FileOutputStream|readText|writeText|readBytes|writeBytes|"
    r"readFile|writeFile|readFileSync|writeFileSync|Files\.read\w*|Files\.write\w*|File)\s*\("
)
_PATH_VALIDATION_GUARD_RE = re.compile(
    r"\b(?:canonicalPath|getCanonicalPath|canonicalFile|getCanonicalFile|normalize|"
    r"isPathAllowed|resolveSafePath|sandboxRoot|assertInsideSandbox|contains\s*\(\s*['\"]\.\.['\"]\)|"
    r"startsWith\s*\(|pathTraversal)\b",
    re.IGNORECASE,
)
_REFLECTION_RE = re.compile(
    r"\b(?:Class\.forName\s*\(|loadClass\s*\(|getDeclaredMethod\s*\(|getMethod\s*\()"
)
_REFLECTION_ALLOWLIST_RE = re.compile(
    r"\b(?:ALLOWED_CLASSES|ALLOWED_METHODS|classAllowlist|methodAllowlist|isAllowedClass|"
    r"allowlist|allowList)\b",
    re.IGNORECASE,
)
_EXPORT_UTS_FN_RE = re.compile(
    r"^[ \t]*export\s+(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)",
    re.MULTILINE,
)
_EXPORT_UTS_CONST_FN_RE = re.compile(
    r"^[ \t]*export\s+const\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*(?::[^=]*)?=>",
    re.MULTILINE,
)
_PATH_PARAM_HINT_RE = re.compile(r"(?:path|file|uri|dir|name|target|dest|src)", re.IGNORECASE)

_BYTECODE_SENSITIVE_CLASSES = (
    ("java/lang/Runtime", "Runtime.exec"),
    ("java/lang/ProcessBuilder", "ProcessBuilder"),
    ("java/io/File", "File"),
    ("java/io/FileInputStream", "FileInputStream"),
    ("java/io/FileOutputStream", "FileOutputStream"),
    ("android/content/ContentResolver", "ContentResolver"),
    ("android/content/ClipboardManager", "ClipboardManager"),
    ("android/content/SharedPreferences", "SharedPreferences"),
)

_SENSITIVE_COMPONENT_TAGS = ("activity", "activity-alias", "receiver", "service")


def _esc(val: str) -> str:
    return html.escape(val, quote=True)


def _md_cell(val: str) -> str:
    return val.replace("\r", " ").replace("\n", " ").replace("|", "\\|").strip()


def _line_of_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _find_matching_brace(text: str, open_idx: int) -> int:
    depth = 0
    for idx in range(open_idx, len(text)):
        ch = text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return idx
    return -1


def _make_finding(
    *,
    rule_id: str,
    family: str,
    severity: str,
    location: str,
    line: int | None,
    symbol: str,
    message: str,
    recommendation: str,
) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "family": family,
        "severity": severity,
        "blocking": True,
        "location": redact_text(location),
        "line": line,
        "symbol": redact_text(symbol),
        "message": redact_text(message),
        "recommendation": redact_text(recommendation),
    }


def _validate_target_root(target_dir: str | Path) -> Path:
    raw = str(target_dir)
    if not raw.strip() or "\x00" in raw:
        raise Aar2UtsError(E_ARGUMENT, "Invalid project/plugin directory path.")
    target = Path(target_dir)
    if target.is_symlink():
        raise Aar2UtsError(
            E_ARGUMENT,
            redact_text(f"Refusing symlink directory: {raw}"),
            path=redact_text(raw),
        )
    if not target.exists():
        raise Aar2UtsError(
            E_NOT_FOUND,
            redact_text(f"Directory not found: {raw}"),
            path=redact_text(raw),
        )
    if not target.is_dir():
        raise Aar2UtsError(
            E_NOT_FOUND,
            redact_text(f"Path is not a directory: {raw}"),
            path=redact_text(raw),
        )
    return target.resolve()


def _collect_readonly_entries(resolved_root: Path) -> dict[str, list[Path]]:
    """Walk target strictly read-only, refusing any symlink or path escape."""
    sources: list[Path] = []
    manifests: list[Path] = []
    configs: list[Path] = []
    archives: list[Path] = []

    stack = [resolved_root]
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
                    redact_text(f"Refusing symlink inside audited directory: {entry.name}"),
                )
            try:
                real = entry.resolve()
            except OSError as exc:
                raise Aar2UtsError(E_IO, redact_text(f"Could not resolve {entry.name}: {exc}")) from exc
            if not real.is_relative_to(resolved_root):
                raise Aar2UtsError(
                    E_ARGUMENT,
                    redact_text(f"Refusing path escaping audited directory: {entry.name}"),
                )
            if entry.is_dir():
                if entry.name in SKIP_DIRS:
                    continue
                stack.append(entry)
                continue
            if not entry.is_file():
                continue

            lower_name = entry.name.lower()
            suffix = entry.suffix.lower()
            if lower_name == "androidmanifest.xml":
                manifests.append(entry)
            elif lower_name == "config.json" and "app-android" in entry.parts:
                configs.append(entry)
            elif suffix in ARCHIVE_EXTENSIONS:
                archives.append(entry)
                if len(archives) > MAX_ARCHIVES:
                    raise Aar2UtsError(E_ARGUMENT, f"Audited directory exceeds {MAX_ARCHIVES} .aar/.jar archive limit.")
            elif suffix in SOURCE_EXTENSIONS:
                sources.append(entry)
                if len(sources) > MAX_SOURCE_FILES:
                    raise Aar2UtsError(E_ARGUMENT, f"Audited directory exceeds {MAX_SOURCE_FILES} source file limit.")

    return {
        "sources": sorted(sources),
        "manifests": sorted(manifests),
        "configs": sorted(configs),
        "archives": sorted(archives),
    }


def _read_text_bounded(path: Path, *, max_bytes: int = MAX_SOURCE_FILE_BYTES) -> str:
    try:
        size = path.stat().st_size
        if size > max_bytes:
            raise Aar2UtsError(
                E_IO,
                redact_text(f"File {path.name} exceeds max size ({size} > {max_bytes} bytes)."),
            )
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise Aar2UtsError(E_IO, redact_text(f"Could not read {path.name}: {exc}")) from exc


def _extract_block_from_offset(code_no_strings: str, code_no_comments: str, start_idx: int) -> tuple[str, int]:
    """Return (block_text_no_comments, end_offset) for the first {...} block starting at/after start_idx."""
    brace_idx = code_no_strings.find("{", start_idx)
    if brace_idx == -1:
        return code_no_comments[start_idx : min(len(code_no_comments), start_idx + 400)], min(
            len(code_no_comments), start_idx + 400
        )
    end_idx = _find_matching_brace(code_no_strings, brace_idx)
    if end_idx == -1:
        return code_no_comments[start_idx:], len(code_no_comments)
    return code_no_comments[start_idx : end_idx + 1], end_idx


def _scan_source_br101(rel: str, raw_text: str, no_comments: str, no_strings: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for label, pattern, detail, rec in (
        (
            "setAllowFileAccessFromFileURLs(true)",
            _ALLOW_FILE_URLS_RE,
            "WebView enables `allowFileAccessFromFileURLs=true`, allowing file:// pages to read arbitrary local app files.",
            "Call `settings.setAllowFileAccessFromFileURLs(false)` (default on API 30+) and serve bundled assets via `WebViewAssetLoader`.",
        ),
        (
            "setAllowUniversalAccessFromFileURLs(true)",
            _ALLOW_UNIVERSAL_URLS_RE,
            "WebView enables `allowUniversalAccessFromFileURLs=true`, permitting file:// scripts to read cross-origin HTTP/HTTPS responses.",
            "Call `settings.setAllowUniversalAccessFromFileURLs(false)` and isolate local HTML behind an HTTPS virtual host.",
        ),
        (
            "MIXED_CONTENT_ALWAYS_ALLOW",
            _MIXED_CONTENT_ALWAYS_RE,
            "WebView sets `MIXED_CONTENT_ALWAYS_ALLOW`, allowing HTTPS pages to load insecure HTTP subresources susceptible to MitM injection.",
            "Use `WebSettings.MIXED_CONTENT_NEVER_ALLOW` for production WebViews.",
        ),
    ):
        for match in pattern.finditer(no_strings):
            findings.append(
                _make_finding(
                    rule_id="BR101",
                    family="BR1xx",
                    severity="high",
                    location=rel,
                    line=_line_of_offset(no_strings, match.start()),
                    symbol=label,
                    message=detail,
                    recommendation=rec,
                )
            )

    for ssl_match in _SSL_ERROR_HANDLER_DECL_RE.finditer(no_strings):
        block_text, _ = _extract_block_from_offset(no_strings, no_comments, ssl_match.start())
        proceed_match = _SSL_PROCEED_RE.search(block_text)
        if proceed_match:
            abs_off = ssl_match.start() + proceed_match.start()
            findings.append(
                _make_finding(
                    rule_id="BR101",
                    family="BR1xx",
                    severity="high",
                    location=rel,
                    line=_line_of_offset(no_comments, abs_off),
                    symbol="onReceivedSslError.proceed()",
                    message="`onReceivedSslError` invokes `handler.proceed()`, disabling TLS certificate validation and enabling MitM attacks.",
                    recommendation="Call `handler.cancel()` on TLS errors; never ship `handler.proceed()` in production builds.",
                )
            )

    return findings


def _scan_source_br102(rel: str, raw_text: str, no_comments: str, no_strings: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen_lines: set[int] = set()
    for annot_match in _JS_INTERFACE_ANNOT_RE.finditer(no_strings):
        after_annot = no_strings[annot_match.end() : annot_match.end() + 260]
        header_match = _METHOD_HEADER_RE.search(after_annot)
        method_name = "annotatedMethod"
        if header_match:
            method_name = header_match.group(1) or header_match.group(2) or "annotatedMethod"
        block_text, _ = _extract_block_from_offset(no_strings, no_comments, annot_match.start())
        if _ORIGIN_ALLOWLIST_GUARD_RE.search(block_text):
            continue
        hit_sinks: list[str] = []
        for sink_label, sink_re in _JS_RISKY_SINKS:
            if sink_re.search(block_text):
                hit_sinks.append(sink_label)
        if hit_sinks:
            lineno = _line_of_offset(no_strings, annot_match.start())
            if lineno in seen_lines:
                continue
            seen_lines.add(lineno)
            sinks_str = ", ".join(hit_sinks)
            findings.append(
                _make_finding(
                    rule_id="BR102",
                    family="BR1xx",
                    severity="high",
                    location=rel,
                    line=lineno,
                    symbol=f"@JavascriptInterface {method_name}",
                    message=(
                        f"Exposed `@JavascriptInterface` method `{method_name}` reaches sensitive native API(s) "
                        f"({sinks_str}) without an origin/allowlist verification guard."
                    ),
                    recommendation=(
                        "Remove high-privilege sinks from `@JavascriptInterface` or enforce strict HTTPS origin "
                        "allowlist checks (e.g., `ALLOWED_ORIGINS` / `isAllowedOrigin`) before executing."
                    ),
                )
            )
    return findings


def _scan_source_br201(rel: str, raw_text: str, no_comments: str, no_strings: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    # Find enclosing method/block spans containing Intent.parseUri or getParcelableExtra.
    sources_found: list[tuple[int, str]] = []
    for m in _INTENT_PARSE_URI_RE.finditer(no_strings):
        sources_found.append((m.start(), "Intent.parseUri"))
    for m in _PARCELABLE_EXTRA_RE.finditer(no_strings):
        sources_found.append((m.start(), "getParcelableExtra"))

    if not sources_found:
        return findings

    # Build enclosing function blocks heuristically so sanitization in the same function suppresses FP.
    func_starts: list[int] = [
        m.start()
        for m in re.finditer(
            r"(?:^\s*(?:override\s+|private\s+|public\s+|protected\s+|internal\s+|export\s+|async\s+|static\s+|final\s+)*"
            r"(?:fun|function)\s+[A-Za-z_][A-Za-z0-9_]*\s*\(|"
            r"^\s*(?:override\s+|private\s+|public\s+|protected\s+|static\s+|final\s+)*"
            r"[A-Za-z0-9_<>,\[\].?]+\s+[A-Za-z_][A-Za-z0-9_]*\s*\([^;\n]*\)\s*(?:\{|$))",
            no_strings,
            re.MULTILINE,
        )
    ]

    reported_spans: set[tuple[int, str]] = set()
    for src_off, src_label in sources_found:
        enclosing_start = 0
        for fs in func_starts:
            if fs <= src_off:
                enclosing_start = fs
            else:
                break
        block_text, block_end = _extract_block_from_offset(no_strings, no_comments, enclosing_start)
        if block_end < src_off:
            # Fallback to whole file tail if heuristic missed outer brace.
            block_text = no_comments[src_off : min(len(no_comments), src_off + 1200)]
            block_end = min(len(no_comments), src_off + 1200)
        if not _INTENT_SINK_RE.search(block_text):
            continue

        # False-positive guard 1: explicitly clears component AND selector.
        if _INTENT_CLEAR_COMPONENT_RE.search(block_text) and _INTENT_CLEAR_SELECTOR_RE.search(block_text):
            continue
        # False-positive guard 2: resolves target activity and checks allowlist/packageName.
        if _INTENT_RESOLVE_RE.search(block_text) and _INTENT_ALLOWLIST_RE.search(block_text):
            continue

        span_key = (enclosing_start, src_label)
        if span_key in reported_spans:
            continue
        reported_spans.add(span_key)
        findings.append(
            _make_finding(
                rule_id="BR201",
                family="BR2xx",
                severity="high",
                location=rel,
                line=_line_of_offset(no_strings, src_off),
                symbol=src_label,
                message=(
                    f"Potential Intent Redirection: untrusted intent from `{src_label}` reaches a component "
                    "launch/broadcast sink without clearing `component`/`selector` or verifying `resolveActivity` against an allowlist."
                ),
                recommendation=(
                    "For `Intent.parseUri`, call `intent.setComponent(null)` and `intent.setSelector(null)` and "
                    "restrict category to `CATEGORY_BROWSABLE`; verify `resolveActivity` package against a strict allowlist."
                ),
            )
        )
    return findings


def _scan_source_br301(rel: str, raw_text: str, no_comments: str, no_strings: str) -> list[dict[str, Any]]:
    in_bridge_scope = ("utssdk/" in rel) or rel.endswith(".uts") or (
        "bridge" in rel.lower() and rel.endswith((".kt", ".java", ".ts"))
    )
    if not in_bridge_scope:
        return []

    findings: list[dict[str, Any]] = []
    # Check sensitive device/user data reads without consent/permission guard.
    fn_spans: list[tuple[str, str, int, int, str]] = []
    for pat in (_EXPORT_UTS_FN_RE, _EXPORT_UTS_CONST_FN_RE):
        for m in pat.finditer(no_strings):
            fn_name = m.group(1)
            params = m.group(2) or ""
            body, end_off = _extract_block_from_offset(no_strings, no_comments, m.start())
            fn_spans.append((fn_name, params, m.start(), end_off, body))

    # Also treat Kotlin/Java functions inside utssdk/ as bridge entrypoints.
    if not fn_spans and rel.endswith((".kt", ".java")):
        for m in re.finditer(
            r"\b(?:fun\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)|"
            r"(?:public|internal)\s+[A-Za-z0-9_<>,\[\].?]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\))",
            no_strings,
        ):
            fn_name = m.group(1) or m.group(3) or "bridgeFn"
            params = m.group(2) or m.group(4) or ""
            body, end_off = _extract_block_from_offset(no_strings, no_comments, m.start())
            fn_spans.append((fn_name, params, m.start(), end_off, body))

    # Fallback: file-level scan if no function header matched.
    if not fn_spans:
        fn_spans.append((Path(rel).stem, "", 0, len(no_comments), no_comments))

    seen_keys: set[tuple[str, str, int]] = set()
    for fn_name, params, start_off, _end_off, body in fn_spans:
        lineno = _line_of_offset(no_strings, start_off)
        # 1. Sensitive data exposure (IMEI/OAID/MAC/ANDROID_ID/contacts/clipboard)
        hit_data = [label for label, rx in _SENSITIVE_DATA_APIS if rx.search(body)]
        if hit_data and not _PRIVACY_CONSENT_GUARD_RE.search(body):
            key = ("data", fn_name, lineno)
            if key not in seen_keys:
                seen_keys.add(key)
                findings.append(
                    _make_finding(
                        rule_id="BR301",
                        family="BR3xx",
                        severity="high",
                        location=rel,
                        line=lineno,
                        symbol=f"{fn_name} ({', '.join(hit_data)})",
                        message=(
                            f"Bridge function `{fn_name}` accesses sensitive identifier/user data "
                            f"({', '.join(hit_data)}) without a privacy consent or runtime permission guard."
                        ),
                        recommendation=(
                            "Gate sensitive reads behind explicit user privacy consent (e.g. `hasPrivacyConsent()`) "
                            "and runtime permission checks; avoid exporting raw IMEI/MAC/ANDROID_ID to H5."
                        ),
                    )
                )

        # 2. Path traversal in file read/write functions accepting path-like string arguments
        if _PATH_PARAM_HINT_RE.search(params) and _FILE_IO_RE.search(body):
            if not _PATH_VALIDATION_GUARD_RE.search(body):
                key = ("path", fn_name, lineno)
                if key not in seen_keys:
                    seen_keys.add(key)
                    findings.append(
                        _make_finding(
                            rule_id="BR301",
                            family="BR3xx",
                            severity="high",
                            location=rel,
                            line=lineno,
                            symbol=f"{fn_name} (path_traversal)",
                            message=(
                                f"Bridge function `{fn_name}` passes JS/caller path arguments into file I/O "
                                "without canonicalization or sandbox containment checks (vulnerable to `../` traversal)."
                            ),
                            recommendation=(
                                "Resolve `canonicalPath` / `normalize()`, reject `..` segments, and verify the path "
                                "starts with the app's allowed sandbox root directory."
                            ),
                        )
                    )

        # 3. Dynamic reflection without allowlist
        if _REFLECTION_RE.search(body) and not _REFLECTION_ALLOWLIST_RE.search(body):
            key = ("reflect", fn_name, lineno)
            if key not in seen_keys:
                seen_keys.add(key)
                findings.append(
                    _make_finding(
                        rule_id="BR301",
                        family="BR3xx",
                        severity="high",
                        location=rel,
                        line=lineno,
                        symbol=f"{fn_name} (reflection)",
                        message=(
                            f"Bridge function `{fn_name}` invokes dynamic reflection (`Class.forName` / "
                            "`loadClass` / `getDeclaredMethod`) without an explicit class/method allowlist."
                        ),
                        recommendation=(
                            "Replace dynamic reflection with typed static dispatch or validate class/method names "
                            "against an immutable allowlist (`ALLOWED_CLASSES`)."
                        ),
                    )
                )

    return findings


def _scan_manifest_xml(rel: str, xml_text: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Audit AndroidManifest.xml text for BR202 (DeepLink/exported hijack) and BR302 (permissions/cleartext)."""
    findings: list[dict[str, Any]] = []
    meta: dict[str, Any] = {
        "location": rel,
        "package": None,
        "uses_cleartext_traffic": None,
        "exported_components": 0,
        "http_deeplinks": 0,
        "permissions": [],
    }
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise Aar2UtsError(E_PARSE, redact_text(f"Invalid AndroidManifest.xml ({rel}): {exc}")) from exc

    if root.tag.split("}")[-1] != "manifest":
        return findings, meta

    package = root.attrib.get("package") or _get_attr(root, "package")
    meta["package"] = package.strip() if isinstance(package, str) and package.strip() else None

    # Detect explicit inline justification comments: <!-- justify: android.permission.READ_PHONE_STATE ... -->
    justified_perms = set(re.findall(r"justify\s*:\s*(android\.permission\.[A-Z0-9_]+)", xml_text, re.IGNORECASE))
    justified_perms = {p.upper().replace("ANDROID.PERMISSION.", "android.permission.") for p in justified_perms}

    permissions: list[str] = []
    for tag_name in ("uses-permission", "uses-permission-sdk-23"):
        for elem in root.findall(tag_name):
            perm = _get_attr(elem, "name")
            if perm:
                perm = perm.strip()
                if perm and perm not in permissions:
                    permissions.append(perm)
    meta["permissions"] = permissions

    for perm in permissions:
        if perm in OVERBROAD_PERMISSIONS and perm not in justified_perms:
            sev, reason = OVERBROAD_PERMISSIONS[perm]
            findings.append(
                _make_finding(
                    rule_id="BR302",
                    family="BR3xx",
                    severity=sev,
                    location=rel,
                    line=None,
                    symbol=perm,
                    message=f"Over-broad permission `{perm}` declared without documented justification. {reason}",
                    recommendation=(
                        f"Remove `{perm}` if unused, or document its narrow justification in "
                        "`utssdk/app-android/config.json` (`permissionJustifications`)."
                    ),
                )
            )

    app = root.find("application")
    if app is not None:
        cleartext = _parse_bool_or_none(_get_attr(app, "usesCleartextTraffic"))
        meta["uses_cleartext_traffic"] = cleartext
        if cleartext is True:
            findings.append(
                _make_finding(
                    rule_id="BR302",
                    family="BR3xx",
                    severity="high",
                    location=rel,
                    line=None,
                    symbol="usesCleartextTraffic=true",
                    message="`application` sets `android:usesCleartextTraffic=\"true\"`, enabling plaintext HTTP traffic vulnerable to interception and script injection.",
                    recommendation="Set `android:usesCleartextTraffic=\"false\"` and enforce HTTPS via Network Security Config.",
                )
            )

        for comp in list(app):
            comp_tag = comp.tag.split("}")[-1]
            if comp_tag not in _SENSITIVE_COMPONENT_TAGS:
                continue
            comp_name = _resolve_component_name(_get_attr(comp, "name"), meta["package"]) or f"<{comp_tag}>"
            exported = _parse_bool_or_none(_get_attr(comp, "exported"))
            comp_perm = _get_attr(comp, "permission")
            intent_filters = comp.findall("intent-filter")
            is_launcher = False
            has_verified_applink = False

            for flt in intent_filters:
                auto_verify = _parse_bool_or_none(_get_attr(flt, "autoVerify"))
                actions = {_get_attr(a, "name") for a in flt.findall("action")}
                categories = {_get_attr(c, "name") for c in flt.findall("category")}
                if (
                    "android.intent.action.MAIN" in actions
                    and "android.intent.category.LAUNCHER" in categories
                ):
                    is_launcher = True

                http_schemes: list[str] = []
                for data_el in flt.findall("data"):
                    scheme = (_get_attr(data_el, "scheme") or "").strip().lower()
                    if scheme in ("http", "https"):
                        http_schemes.append(scheme)
                        meta["http_deeplinks"] += 1
                if http_schemes:
                    if auto_verify is True:
                        has_verified_applink = True
                    else:
                        findings.append(
                            _make_finding(
                                rule_id="BR202",
                                family="BR2xx",
                                severity="high",
                                location=rel,
                                line=None,
                                symbol=f"{comp_name} ({'/'.join(sorted(set(http_schemes)))})",
                                message=(
                                    f"<{comp_tag}> `{comp_name}` handles HTTP/HTTPS deep links without "
                                    "`android:autoVerify=\"true\"`, enabling app link hijacking by malicious apps."
                                ),
                                recommendation=(
                                    "Add `android:autoVerify=\"true\"` on the `<intent-filter>` and host a valid "
                                    "Digital Asset Links `assetlinks.json` file on the target HTTPS origin."
                                ),
                            )
                        )

            if exported is True:
                meta["exported_components"] += 1
                if not comp_perm and not is_launcher and not has_verified_applink:
                    findings.append(
                        _make_finding(
                            rule_id="BR202",
                            family="BR2xx",
                            severity="high",
                            location=rel,
                            line=None,
                            symbol=f"{comp_tag}:{comp_name}",
                            message=(
                                f"Exported <{comp_tag}> `{comp_name}` has `android:exported=\"true\"` without an "
                                "`android:permission` guard, exposing it to arbitrary third-party intents."
                            ),
                            recommendation=(
                                "Set `android:exported=\"false\"` for internal components, or guard required external "
                                "entrypoints with a `signature`-level `android:permission`."
                            ),
                        )
                    )

    return findings, meta


def _scan_android_config_json(rel: str, raw_text: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    try:
        raw_bytes = raw_text.encode("utf-8")
        _check_json_nesting(raw_bytes, Path(rel))
        data = _parse_json5_object(raw_text, label=rel)
    except (ValueError, Aar2UtsError):
        return findings

    justifications_raw = data.get("permissionJustifications")
    justified_perms: set[str] = set()
    if isinstance(justifications_raw, dict):
        for k, v in justifications_raw.items():
            if isinstance(k, str) and isinstance(v, str) and v.strip():
                justified_perms.add(k.strip())

    # Check cleartext flag in config.json
    if data.get("usesCleartextTraffic") is True:
        findings.append(
            _make_finding(
                rule_id="BR302",
                family="BR3xx",
                severity="high",
                location=rel,
                line=None,
                symbol="usesCleartextTraffic=true",
                message="`config.json` enables `usesCleartextTraffic: true`, permitting plaintext HTTP traffic.",
                recommendation="Remove `usesCleartextTraffic: true` or set it to `false` and enforce HTTPS.",
            )
        )

    # Check over-broad permissions in config.json
    perms_raw = data.get("permissions")
    if isinstance(perms_raw, list):
        for item in perms_raw:
            if not isinstance(item, str):
                continue
            perm = item.strip()
            if perm in OVERBROAD_PERMISSIONS and perm not in justified_perms:
                sev, reason = OVERBROAD_PERMISSIONS[perm]
                findings.append(
                    _make_finding(
                        rule_id="BR302",
                        family="BR3xx",
                        severity=sev,
                        location=rel,
                        line=None,
                        symbol=perm,
                        message=f"`config.json` declares over-broad permission `{perm}` without justification. {reason}",
                        recommendation=(
                            f"Drop `{perm}` from `config.json` or record a concise reason under "
                            f"`permissionJustifications[\"{perm}\"]`."
                        ),
                    )
                )

    return findings


def _scan_archive_bytecode(archive_path: Path, rel_archive: str) -> tuple[list[dict[str, Any]], int]:
    """Scan bundled .aar/.jar files using classfile.inspect_class_bridge_surface()."""
    findings: list[dict[str, Any]] = []
    classes_scanned = 0
    try:
        size = archive_path.stat().st_size
        if size > MAX_ARCHIVE_BYTES:
            raise Aar2UtsError(
                E_ARCHIVE,
                redact_text(f"Archive {rel_archive} exceeds size limit ({size} > {MAX_ARCHIVE_BYTES})."),
            )
        raw_bytes = archive_path.read_bytes()
    except OSError as exc:
        raise Aar2UtsError(E_IO, redact_text(f"Could not read archive {rel_archive}: {exc}")) from exc

    def _scan_class_entries(zf: ZipFile, prefix: str, entries: list[str]) -> None:
        nonlocal classes_scanned
        for entry in sorted(entries):
            if not entry.endswith(".class") or entry.startswith("META-INF/") or entry == "module-info.class":
                continue
            cls_bytes = zf.read(entry)
            classes_scanned += 1
            try:
                surface = inspect_class_bridge_surface(cls_bytes)
            except ClassParseError:
                continue
            class_loc = f"{prefix}{entry}"
            java_name = surface["java_name"]

            for inv in surface["insecure_invocations"]:
                findings.append(
                    _make_finding(
                        rule_id="BR101",
                        family="BR1xx",
                        severity="high",
                        location=class_loc,
                        line=None,
                        symbol=f"{java_name}.{inv['method']}",
                        message=(
                            f"Bundled bytecode `{java_name}.{inv['method']}` invokes insecure WebView/TLS API "
                            f"`{inv['target']}`."
                        ),
                        recommendation="Request a hardened SDK AAR build or disable unsafe WebView file/mixed-content/SSL settings.",
                    )
                )

            sensitive_refs = [
                label
                for cls_prefix, label in _BYTECODE_SENSITIVE_CLASSES
                if cls_prefix in surface["class_refs"]
            ]
            for js_m in surface["javascript_interface_methods"]:
                ref_note = (
                    f" Class references sensitive API(s): {', '.join(sensitive_refs)}."
                    if sensitive_refs
                    else ""
                )
                findings.append(
                    _make_finding(
                        rule_id="BR102",
                        family="BR1xx",
                        severity="high",
                        location=class_loc,
                        line=None,
                        symbol=f"{java_name}.{js_m['name']}{js_m['descriptor']}",
                        message=(
                            f"Bundled archive exposes `@JavascriptInterface` method "
                            f"`{java_name}.{js_m['name']}` to WebView JavaScript.{ref_note}"
                        ),
                        recommendation=(
                            "Audit the vendor SDK's `@JavascriptInterface` bridge for origin validation and "
                            "avoid exposing arbitrary file/exec/preferences/clipboard access to untrusted web content."
                        ),
                    )
                )

    try:
        with ZipFile(io.BytesIO(raw_bytes), "r") as outer_zf:
            entries = _validate_archive_entries(outer_zf, rel_archive)
            if archive_path.suffix.lower() == ".jar":
                _scan_class_entries(outer_zf, f"{rel_archive}!/", entries)
            else:
                for entry in sorted(entries):
                    if entry == "classes.jar" or (entry.startswith("libs/") and entry.endswith(".jar")):
                        jar_bytes = outer_zf.read(entry)
                        try:
                            with ZipFile(io.BytesIO(jar_bytes), "r") as inner_zf:
                                inner_entries = _validate_archive_entries(inner_zf, f"{rel_archive}!/{entry}")
                                _scan_class_entries(inner_zf, f"{rel_archive}!/{entry}!/", inner_entries)
                        except (BadZipFile, zlib.error):
                            continue
    except (BadZipFile, zlib.error) as exc:
        raise Aar2UtsError(E_ARCHIVE, redact_text(f"Corrupt archive {rel_archive}: {exc}")) from exc

    return findings, classes_scanned


def render_bridge_audit_svg(report: dict[str, Any]) -> str:
    """Render a standalone pure-SVG Bridge Attack Surface card (zero scripts, escaped text)."""
    summary = report["summary"]
    by_rule = summary["by_rule"]
    is_pass = report["status"] == "pass"
    verdict_label = "PASS" if is_pass else "BLOCKED"
    verdict_fill = "#166534" if is_pass else "#991b1b"
    verdict_bg = "#dcfce7" if is_pass else "#fee2e2"
    verdict_border = "#86efac" if is_pass else "#fca5a5"
    target_name = _esc(report["inputs"]["target_dir_name"])
    tool_ver = _esc(report["tool_version"])

    br1_count = by_rule["BR101"] + by_rule["BR102"]
    br2_count = by_rule["BR201"] + by_rule["BR202"]
    br3_count = by_rule["BR301"] + by_rule["BR302"]

    def _tone(count: int) -> tuple[str, str, str]:
        if count == 0:
            return ("#f0fdf4", "#bbf7d0", "#166534")
        return ("#fef2f2", "#fecaca", "#991b1b")

    b1_bg, b1_bd, b1_fg = _tone(br1_count)
    b2_bg, b2_bd, b2_fg = _tone(br2_count)
    b3_bg, b3_bd, b3_fg = _tone(br3_count)

    return redact_text(
        "<svg xmlns='http://www.w3.org/2000/svg' width='920' height='360' viewBox='0 0 920 360' role='img' "
        "aria-label='aar2uts bridge-audit Bridge Attack Surface card'>"
        "<rect width='920' height='360' rx='12' fill='#f4f7fb'/>"
        "<rect x='16' y='16' width='888' height='328' rx='10' fill='#ffffff' stroke='#cbd5e1' stroke-width='1.5'/>"
        "<rect x='16' y='16' width='888' height='54' rx='10' fill='#0f172a'/>"
        "<rect x='16' y='52' width='888' height='18' fill='#0f172a'/>"
        "<text x='36' y='49' font-family='Segoe UI, -apple-system, sans-serif' font-size='19' font-weight='700' fill='#f8fafc'>"
        "Bridge Attack Surface Card</text>"
        f"<text x='298' y='48' font-family='Consolas, monospace' font-size='12' fill='#94a3b8'>aar2uts v{tool_ver} · {target_name}</text>"
        f"<rect x='770' y='29' width='114' height='28' rx='14' fill='{verdict_bg}' stroke='{verdict_border}'/>"
        f"<text x='827' y='48' text-anchor='middle' font-family='Consolas, monospace' font-size='12.5' font-weight='700' fill='{verdict_fill}'>{verdict_label}</text>"
        # Three attack-surface domain cards
        f"<rect x='36' y='92' width='268' height='166' rx='10' fill='{b1_bg}' stroke='{b1_bd}' stroke-width='1.5'/>"
        f"<text x='54' y='120' font-family='Consolas, monospace' font-size='13' font-weight='700' fill='{b1_fg}'>BR1xx · WebView &amp; JS Bridge</text>"
        f"<text x='54' y='152' font-family='Segoe UI, sans-serif' font-size='28' font-weight='700' fill='{b1_fg}'>{br1_count} finding(s)</text>"
        f"<text x='54' y='182' font-family='Consolas, monospace' font-size='11.5' fill='#334155'>BR101 WebView/SSL: {by_rule['BR101']}</text>"
        f"<text x='54' y='204' font-family='Consolas, monospace' font-size='11.5' fill='#334155'>BR102 @JavascriptInterface: {by_rule['BR102']}</text>"
        "<text x='54' y='236' font-family='Segoe UI, sans-serif' font-size='11' fill='#64748b'>Source + AAR/JAR bytecode</text>"
        f"<rect x='326' y='92' width='268' height='166' rx='10' fill='{b2_bg}' stroke='{b2_bd}' stroke-width='1.5'/>"
        f"<text x='344' y='120' font-family='Consolas, monospace' font-size='13' font-weight='700' fill='{b2_fg}'>BR2xx · Intent &amp; DeepLink</text>"
        f"<text x='344' y='152' font-family='Segoe UI, sans-serif' font-size='28' font-weight='700' fill='{b2_fg}'>{br2_count} finding(s)</text>"
        f"<text x='344' y='182' font-family='Consolas, monospace' font-size='11.5' fill='#334155'>BR201 Intent Redirect: {by_rule['BR201']}</text>"
        f"<text x='344' y='204' font-family='Consolas, monospace' font-size='11.5' fill='#334155'>BR202 DeepLink/Exported: {by_rule['BR202']}</text>"
        "<text x='344' y='236' font-family='Segoe UI, sans-serif' font-size='11' fill='#64748b'>AndroidManifest + handlers</text>"
        f"<rect x='616' y='92' width='268' height='166' rx='10' fill='{b3_bg}' stroke='{b3_bd}' stroke-width='1.5'/>"
        f"<text x='634' y='120' font-family='Consolas, monospace' font-size='13' font-weight='700' fill='{b3_fg}'>BR3xx · H5&lt;-&gt;UTS &amp; Config</text>"
        f"<text x='634' y='152' font-family='Segoe UI, sans-serif' font-size='28' font-weight='700' fill='{b3_fg}'>{br3_count} finding(s)</text>"
        f"<text x='634' y='182' font-family='Consolas, monospace' font-size='11.5' fill='#334155'>BR301 Data/Path/Reflect: {by_rule['BR301']}</text>"
        f"<text x='634' y='204' font-family='Consolas, monospace' font-size='11.5' fill='#334155'>BR302 Perms/Cleartext: {by_rule['BR302']}</text>"
        "<text x='634' y='236' font-family='Segoe UI, sans-serif' font-size='11' fill='#64748b'>utssdk/ + config.json</text>"
        # Footer summary bar
        "<rect x='36' y='278' width='848' height='46' rx='8' fill='#f8fafc' stroke='#e2e8f0'/>"
        f"<text x='54' y='306' font-family='Consolas, monospace' font-size='12' fill='#1e293b'>"
        f"exit_code={report['exit_code']}  total={summary['total_findings']}  blocking={summary['blocking_count']}  "
        f"sources={report['inputs']['source_file_count']}  manifests={report['inputs']['manifest_count']}  "
        f"archives={report['inputs']['archive_count']}  classes={report['inputs']['bytecode_classes_scanned']}</text>"
        "<text x='866' y='306' text-anchor='end' font-family='Segoe UI, sans-serif' font-size='11' fill='#64748b'>"
        "100% offline · read-only · auto-redacted</text>"
        "</svg>\n"
    )


def render_bridge_audit_text(report: dict[str, Any]) -> str:
    """Render concise redacted text output for `bridge-audit`."""
    verdict = "PASS" if report["status"] == "pass" else "FAIL"
    inp = report["inputs"]
    summary = report["summary"]
    by_rule = summary["by_rule"]

    lines: list[str] = [
        f"aar2uts {report['tool_version']} | Android WebView, DeepLink & H5<->UTS Bridge Security Gate",
        f"Verdict:     {verdict} (status={report['status']}, exit_code={report['exit_code']})",
        f"Target:      {inp['target_dir_name']} (sources={inp['source_file_count']}, manifests={inp['manifest_count']}, configs={inp['config_count']}, archives={inp['archive_count']}, classes={inp['bytecode_classes_scanned']})",
        f"Summary:     total={summary['total_findings']}, blocking={summary['blocking_count']} "
        f"(BR101={by_rule['BR101']}, BR102={by_rule['BR102']}, BR201={by_rule['BR201']}, "
        f"BR202={by_rule['BR202']}, BR301={by_rule['BR301']}, BR302={by_rule['BR302']})",
    ]
    if report["findings"]:
        lines.append("")
        lines.append("Findings:")
        for f in report["findings"]:
            loc = f"{f['location']}:{f['line']}" if f["line"] is not None else f["location"]
            lines.append(
                f"  [{f['rule_id']}][{f['severity'].upper()}] {loc} ({f['symbol']}): {f['message']}"
            )
    else:
        lines.append("")
        lines.append("Findings: none (0 BR1xx/BR2xx/BR3xx bridge security issues detected).")

    if report["artifacts"]["emitted"]:
        lines.append("")
        lines.append(f"Reports Emitted ({len(report['artifacts']['files'])} files):")
        for fpath in report["artifacts"]["files"]:
            lines.append(f"  - {fpath}")

    lines.append("")
    lines.append(
        "Boundary: Offline static bridge security audit only (Python 3.11+ stdlib); "
        "verify runtime WebView/Intent/UTS policies in HBuilderX and on physical Android devices."
    )
    return redact_text("\n".join(lines))


def render_bridge_audit_markdown(report: dict[str, Any]) -> str:
    """Render PR-ready redacted Markdown report for `bridge-audit`."""
    verdict = "PASS" if report["status"] == "pass" else "FAIL"
    inp = report["inputs"]
    summary = report["summary"]
    by_rule = summary["by_rule"]

    lines: list[str] = [
        "# Android WebView, DeepLink & H5<->UTS Bridge Security Audit (`bridge-audit`)",
        "",
        f"**Verdict:** `{verdict}` (`status={report['status']}`, `exit_code={report['exit_code']}`)",
        "",
        "## Attack Surface Summary",
        "",
        "| Dimension | Counts |",
        "| --- | --- |",
        f"| Target | `{_md_cell(inp['target_dir_name'])}` |",
        f"| Scanned Inputs | sources={inp['source_file_count']}, manifests={inp['manifest_count']}, configs={inp['config_count']}, archives={inp['archive_count']}, classes={inp['bytecode_classes_scanned']} |",
        f"| `BR1xx` WebView / JS Bridge | `BR101={by_rule['BR101']}`, `BR102={by_rule['BR102']}` |",
        f"| `BR2xx` Intent / DeepLink | `BR201={by_rule['BR201']}`, `BR202={by_rule['BR202']}` |",
        f"| `BR3xx` H5<->UTS / Config | `BR301={by_rule['BR301']}`, `BR302={by_rule['BR302']}` |",
        f"| Totals | `total={summary['total_findings']}`, `blocking={summary['blocking_count']}` |",
        "",
        "## Findings (`BR101` – `BR302`)",
        "",
    ]

    if not report["findings"]:
        lines.append("No bridge security or compliance findings detected.")
    else:
        lines.extend([
            "| Rule | Severity | Location | Symbol | Message | Recommendation |",
            "| --- | --- | --- | --- | --- | --- |",
        ])
        for f in report["findings"]:
            loc = f"{f['location']}:{f['line']}" if f["line"] is not None else f["location"]
            lines.append(
                f"| `{f['rule_id']}` | `{f['severity']}` | `{_md_cell(loc)}` | "
                f"`{_md_cell(f['symbol'])}` | {_md_cell(f['message'])} | {_md_cell(f['recommendation'])} |"
            )

    lines.extend(["", "## Provenance & Scope Boundaries", ""])
    for note in report["provenance"]["notes"]:
        lines.append(f"- {_md_cell(note)}")
    lines.append("")
    return redact_text("\n".join(lines))


def render_bridge_audit_html(report: dict[str, Any]) -> str:
    """Render zero-script CSP-hardened HTML report with inline pure-SVG Bridge Attack Surface card."""
    is_pass = report["status"] == "pass"
    badge_cls = "status-pass" if is_pass else "status-fail"
    badge_txt = "PASS" if is_pass else "FAIL"
    inp = report["inputs"]
    summary = report["summary"]
    svg_card = render_bridge_audit_svg(report)

    finding_rows = "".join(
        "<tr>"
        f"<td><code>{_esc(f['rule_id'])}</code></td>"
        f"<td><span class='pill pill-{_esc(f['severity'])}'>{_esc(f['severity'].upper())}</span></td>"
        f"<td><code>{_esc(f['location'] + (':' + str(f['line']) if f['line'] is not None else ''))}</code></td>"
        f"<td><code>{_esc(f['symbol'])}</code></td>"
        f"<td>{_esc(f['message'])}<div class='small'><strong>Fix:</strong> {_esc(f['recommendation'])}</div></td>"
        "</tr>"
        for f in report["findings"]
    )
    findings_section = (
        "<div class='table-wrap'><table><thead><tr>"
        "<th>Rule</th><th>Severity</th><th>Location</th><th>Symbol</th><th>Details &amp; Recommendation</th>"
        f"</tr></thead><tbody>{finding_rows}</tbody></table></div>"
        if finding_rows
        else "<p class='muted'>No bridge security or compliance findings detected.</p>"
    )
    notes_html = "".join(f"<li>{_esc(note)}</li>" for note in report["provenance"]["notes"])

    return redact_text(
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<meta http-equiv='Content-Security-Policy' content=\"{BRIDGE_HTML_CSP}\">"
        f"<title>aar2uts bridge-audit · {_esc(inp['target_dir_name'])}</title><style>"
        "*{box-sizing:border-box}"
        "body{margin:0;background:#f3f6fa;color:#142130;font:14px/1.6 system-ui,-apple-system,sans-serif}"
        "main{max-width:1180px;margin:28px auto;padding:28px;background:#fff;border:1px solid #d5dfe9;border-radius:14px}"
        "header{display:flex;justify-content:space-between;align-items:baseline;flex-wrap:wrap;gap:12px;border-bottom:2px solid #e2e8f0;padding-bottom:14px}"
        "h1{margin:0;font-size:24px}h2{margin:24px 0 10px;font-size:18px}"
        ".svg-card{margin:18px 0;text-align:center}.svg-card svg{max-width:100%;height:auto}"
        ".status-badge{display:inline-block;padding:2px 10px;border-radius:999px;font-size:13px;font-weight:700}"
        ".status-pass{background:#dcfce7;color:#166534}.status-fail{background:#fee2e2;color:#991b1b}"
        ".pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700}"
        ".pill-high{background:#fee2e2;color:#991b1b}.pill-medium{background:#fef3c7;color:#92400e}"
        ".pill-low{background:#e0f2fe;color:#075985}"
        ".table-wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:13px}"
        "th,td{border:1px solid #dce3eb;padding:9px 10px;text-align:left;vertical-align:top;overflow-wrap:anywhere}"
        "th{background:#eef3f8}tbody tr:nth-child(even){background:#f8fafc}"
        ".small{font-size:12px;color:#526477;margin-top:4px;overflow-wrap:anywhere}"
        ".muted{color:#64748b}code{font-family:ui-monospace,Consolas,monospace;font-size:92%}"
        ".banner{margin:16px 0;padding:12px 16px;border-radius:10px;border-left:5px solid #0f766e;background:#f0fdfa;color:#134e4a}"
        "</style></head><body><main>"
        f"<header><h1>aar2uts bridge-audit</h1>"
        f"<div class='small'><span class='status-badge {badge_cls}'>{badge_txt}</span> · "
        f"exit_code={_esc(str(report['exit_code']))} · aar2uts {_esc(report['tool_version'])} · "
        f"total={_esc(str(summary['total_findings']))}</div></header>"
        "<section class='banner'><strong>Offline Static Bridge Security Gate</strong>: "
        "Zero third-party dependencies, strictly read-only, symlink-safe, auto-redacted "
        "(<code>&lt;USER_HOME&gt;</code>, <code>&lt;REDACTED_SECRET&gt;</code>), and zero-script CSP.</section>"
        f"<section class='svg-card'>{svg_card}</section>"
        "<h2>Findings (<code>BR101</code> – <code>BR302</code>)</h2>"
        f"{findings_section}"
        "<h2>Provenance &amp; Scope Boundaries</h2>"
        f"<ul>{notes_html}</ul>"
        "</main></body></html>\n"
    )


def _compute_bridge_audit_bundle(
    target_dir: str | Path,
    *,
    emit_artifacts: bool = False,
) -> tuple[dict[str, Any], dict[str, str]]:
    resolved_root = _validate_target_root(target_dir)
    entries = _collect_readonly_entries(resolved_root)

    all_findings: list[dict[str, Any]] = []
    scanned_sources: list[str] = []
    scanned_manifests: list[dict[str, Any]] = []
    scanned_configs: list[str] = []
    scanned_archives: list[str] = []
    bytecode_classes_scanned = 0

    for src_path in entries["sources"]:
        rel = src_path.relative_to(resolved_root).as_posix()
        raw_text = _read_text_bounded(src_path)
        no_comments, no_strings = _strip_comments_and_mask_strings(raw_text)
        scanned_sources.append(rel)
        all_findings.extend(_scan_source_br101(rel, raw_text, no_comments, no_strings))
        all_findings.extend(_scan_source_br102(rel, raw_text, no_comments, no_strings))
        all_findings.extend(_scan_source_br201(rel, raw_text, no_comments, no_strings))
        all_findings.extend(_scan_source_br301(rel, raw_text, no_comments, no_strings))

    for manifest_path in entries["manifests"]:
        rel = manifest_path.relative_to(resolved_root).as_posix()
        xml_text = _read_text_bounded(manifest_path)
        mf_findings, mf_meta = _scan_manifest_xml(rel, xml_text)
        all_findings.extend(mf_findings)
        scanned_manifests.append(mf_meta)

    for cfg_path in entries["configs"]:
        rel = cfg_path.relative_to(resolved_root).as_posix()
        cfg_text = _read_text_bounded(cfg_path)
        all_findings.extend(_scan_android_config_json(rel, cfg_text))
        scanned_configs.append(rel)

    for arch_path in entries["archives"]:
        rel = arch_path.relative_to(resolved_root).as_posix()
        arch_findings, cls_count = _scan_archive_bytecode(arch_path, rel)
        all_findings.extend(arch_findings)
        scanned_archives.append(rel)
        bytecode_classes_scanned += cls_count

    sorted_findings = sorted(
        all_findings,
        key=lambda item: (
            -SEVERITY_RANK[item["severity"]],
            item["rule_id"],
            item["location"],
            item["line"] if item["line"] is not None else -1,
            item["symbol"],
        ),
    )

    by_rule = {code: sum(1 for item in sorted_findings if item["rule_id"] == code) for code in RULE_IDS}
    by_severity = {
        sev: sum(1 for item in sorted_findings if item["severity"] == sev)
        for sev in ("high", "medium", "low")
    }
    blocking_count = sum(1 for item in sorted_findings if item["blocking"])
    status = "fail" if blocking_count > 0 else "pass"
    exit_code = 1 if blocking_count > 0 else 0
    artifact_files = (
        ["report.json", "report.md", "report.html", "bridge-audit.svg"]
        if emit_artifacts
        else []
    )

    report: dict[str, Any] = {
        "schema_version": 1,
        "tool": "aar2uts",
        "tool_version": __version__,
        "command": "bridge-audit",
        "status": status,
        "exit_code": exit_code,
        "inputs": {
            "target_dir_name": redact_text(resolved_root.name),
            "source_file_count": len(scanned_sources),
            "manifest_count": len(scanned_manifests),
            "config_count": len(scanned_configs),
            "archive_count": len(scanned_archives),
            "bytecode_classes_scanned": bytecode_classes_scanned,
            "sources": scanned_sources,
            "manifests": scanned_manifests,
            "configs": scanned_configs,
            "archives": scanned_archives,
        },
        "summary": {
            "total_findings": len(sorted_findings),
            "blocking_count": blocking_count,
            "by_severity": by_severity,
            "by_rule": by_rule,
        },
        "findings": sorted_findings,
        "artifacts": {
            "emitted": emit_artifacts,
            "files": artifact_files,
        },
        "provenance": {
            "analysis": "static_bridge_security_audit",
            "offline": True,
            "inputs_modified": False,
            "redacted": True,
            "device_verified": False,
            "hbuilderx_compiled": False,
            "notes": [
                "Offline static security & compliance gate only (pure Python 3.11+ standard library, zero network).",
                "Target directory is inspected strictly read-only and never modified; symlinks are refused.",
                "Host user paths (<USER_HOME>) and secret prefixes (<REDACTED_SECRET>) are redacted across all outputs.",
                "Static analysis reduces bridge risk but does not replace dynamic penetration testing or physical device verification.",
            ],
        },
    }

    report = redact_value(report)

    files: dict[str, str] = {}
    if emit_artifacts:
        files["report.json"] = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
        files["report.md"] = render_bridge_audit_markdown(report)
        files["report.html"] = render_bridge_audit_html(report)
        files["bridge-audit.svg"] = render_bridge_audit_svg(report)

    return report, files


def audit_bridge_security(target_dir: str | Path) -> dict[str, Any]:
    """Run strictly read-only Android WebView / DeepLink / H5<->UTS bridge security audit in memory."""
    report, _ = _compute_bridge_audit_bundle(target_dir, emit_artifacts=False)
    return report


def run_bridge_audit_to_dir(
    target_dir: str | Path,
    *,
    output_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Run bridge-audit, optionally writing create-only report.json/md/html and bridge-audit.svg to output_dir."""
    if output_dir is None:
        return audit_bridge_security(target_dir)

    try:
        out_path = _validate_upgrade_out_dir(output_dir)
    except Aar2UtsError as err:
        raise Aar2UtsError(
            err.code,
            redact_text(err.message),
            path=redact_text(err.path) if err.path is not None else None,
            exit_code=err.exit_code,
        ) from err

    resolved_root = _validate_target_root(target_dir)
    if out_path.resolve().is_relative_to(resolved_root):
        raise Aar2UtsError(
            E_ARGUMENT,
            "Audit --out directory must be outside the read-only audited directory.",
        )

    report, files = _compute_bridge_audit_bundle(target_dir, emit_artifacts=True)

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
            redact_text(f"Failed while writing bridge-audit reports to {out_path}: {exc}"),
            path=redact_text(str(out_path)),
        ) from exc

    return report
