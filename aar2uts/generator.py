"""Generate a uni-app UTS Android plugin scaffold from an inspected .aar or .jar."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any

from .classfile import jvm_type_to_uts
from .errors import Aar2UtsError, E_ARGUMENT, E_IO, E_OUTPUT_EXISTS, E_OUTPUT_PARENT
from .parser import read_and_inspect_archive

_PLUGIN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")

_UTS_RESERVED = frozenset({
    "abstract",
    "any",
    "as",
    "async",
    "await",
    "boolean",
    "break",
    "case",
    "catch",
    "class",
    "const",
    "continue",
    "debugger",
    "default",
    "delete",
    "do",
    "else",
    "enum",
    "export",
    "extends",
    "false",
    "finally",
    "for",
    "from",
    "function",
    "get",
    "if",
    "implements",
    "import",
    "in",
    "instanceof",
    "interface",
    "let",
    "new",
    "null",
    "number",
    "override",
    "package",
    "private",
    "protected",
    "public",
    "return",
    "set",
    "static",
    "string",
    "super",
    "switch",
    "this",
    "throw",
    "true",
    "try",
    "type",
    "typeof",
    "var",
    "void",
    "while",
    "with",
    "yield",
})


def derive_plugin_id(filename: str, package_name: str | None = None) -> str:
    """Derive a clean uni-app UTS plugin id from archive filename or Android package."""
    stem = Path(filename).stem.lower()
    for suffix in ("-release", "-debug", "_release", "_debug"):
        if stem.endswith(suffix):
            stem = stem[: -len(suffix)]
            break
    slug = re.sub(r"[^a-z0-9_-]+", "-", stem).strip("-_")
    if not slug and package_name:
        slug = re.sub(r"[^a-z0-9_-]+", "-", package_name.lower()).strip("-_")
    if not slug or not slug[0].isalnum():
        slug = f"uts-{slug}" if slug else "uts-sdk-plugin"
    return slug[:64]


def validate_plugin_id(plugin_id: str) -> str:
    """Validate an explicit --plugin-id value."""
    if not _PLUGIN_ID_RE.match(plugin_id):
        raise Aar2UtsError(
            E_ARGUMENT,
            f"Invalid plugin id {plugin_id!r}; expected 1-64 chars matching ^[a-z0-9][a-z0-9_-]{{0,63}}$.",
        )
    return plugin_id


def _to_pascal(name: str) -> str:
    parts = [p for p in re.split(r"[^A-Za-z0-9]+", name) if p]
    if not parts:
        return "Sdk"
    joined = "".join(p[0].upper() + p[1:] for p in parts)
    return joined if joined[0].isalpha() else f"Sdk{joined}"


def _to_camel(name: str) -> str:
    parts = [p for p in re.split(r"[^A-Za-z0-9]+", name) if p]
    if not parts:
        return "fn"
    head = parts[0][0].lower() + parts[0][1:]
    tail = "".join(p[0].upper() + p[1:] for p in parts[1:])
    camel = head + tail
    if camel in _UTS_RESERVED or not camel[0].isalpha():
        return f"sdk{camel[0].upper()}{camel[1:]}"
    return camel


def _unique_name(base: str, used: set[str]) -> str:
    candidate = base
    counter = 2
    while candidate in used or candidate in _UTS_RESERVED:
        candidate = f"{base}{counter}"
        counter += 1
    used.add(candidate)
    return candidate


def _public_uts_type(descriptor: str) -> str:
    """Return cross-platform UTS type safe for interface.uts (no unimported Java classes)."""
    return jvm_type_to_uts(descriptor, known_classes=None)


def _format_params_ts(params: list[dict[str, str]], *, cross_platform: bool = True) -> str:
    parts: list[str] = []
    used_p: set[str] = set()
    for idx, p in enumerate(params):
        pname = _unique_name(_to_camel(p["name"] or f"arg{idx}"), used_p)
        ts_type = _public_uts_type(p["descriptor"]) if cross_platform else p["uts_type"]
        parts.append(f"{pname}: {ts_type}")
    return ", ".join(parts)


def _render_package_json(plugin_id: str, report: dict[str, Any], *, thread_safe_callbacks: bool = False) -> str:
    filename = report["input"]["filename"]
    pkg = report["manifest"].get("package")
    display = _to_pascal(plugin_id)
    desc = f"Generated uni-app UTS Android plugin scaffold from {filename}."
    if pkg:
        desc = f"Generated uni-app UTS Android plugin scaffold for {pkg} ({filename})."
    payload = {
        "id": plugin_id,
        "displayName": f"{display} Android UTS Scaffold",
        "version": "0.1.0",
        "description": desc,
        "keywords": ["UTS", "Android", "AAR"],
        "engines": {"HBuilderX": "^5.07" if thread_safe_callbacks else "^4.0"},
        "dcloudext": {"type": "uts"},
        "uni_modules": {"dependencies": [], "encrypt": []},
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def _render_config_json(report: dict[str, Any]) -> str:
    min_sdk = report["manifest"].get("min_sdk_version")
    if not isinstance(min_sdk, int) or min_sdk < 1:
        min_sdk = 21
    payload = {
        "minSdkVersion": min_sdk,
        "dependencies": [],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def _collect_callback_param_imports(
    cb_entry: dict[str, Any],
    imports_needed: dict[str, str],
) -> None:
    imports_needed[cb_entry["java_name"]] = cb_entry["simple_name"]
    for cb_m in cb_entry["methods"]:
        for cb_p in cb_m["params"]:
            raw_desc = cb_p["descriptor"].lstrip("[")
            if raw_desc.startswith("L") and raw_desc.endswith(";"):
                base_java = raw_desc[1:-1].replace("/", ".")
                base_uts = jvm_type_to_uts(raw_desc, known_classes={base_java})
                if cb_p["uts_type"] != _public_uts_type(cb_p["descriptor"]):
                    imports_needed[base_java] = base_uts


def _build_uts_plan(report: dict[str, Any]) -> dict[str, Any]:
    callbacks = {cb["java_name"]: cb for cb in report["callback_interfaces"]}
    used_type_names: set[str] = set()
    used_fn_names: set[str] = set()

    cb_entries: list[dict[str, Any]] = []
    cb_by_java: dict[str, dict[str, Any]] = {}
    for cb in report["callback_interfaces"]:
        simple = cb["simple_name"]
        methods = cb["methods"]
        if len(methods) == 1:
            m = methods[0]
            cb_type_name = _unique_name(f"{_to_pascal(simple)}Callback", used_type_names)
            param_sig = _format_params_ts(m["params"], cross_platform=True)
            ret_ts = _public_uts_type(m["return_descriptor"])
            type_decl = f"export type {cb_type_name} = ({param_sig}) => {ret_ts}"
        else:
            cb_type_name = _unique_name(f"{_to_pascal(simple)}Callbacks", used_type_names)
            field_lines: list[str] = []
            for m in methods:
                param_sig = _format_params_ts(m["params"], cross_platform=True)
                ret_ts = _public_uts_type(m["return_descriptor"])
                field_lines.append(f"  {m['name']}?: ({param_sig}) => {ret_ts}")
            if not field_lines:
                field_lines.append("  onEvent?: (payload: any) => void")
            type_decl = f"export type {cb_type_name} = {{\n" + "\n".join(field_lines) + "\n}"

        entry = {
            "java_name": cb["java_name"],
            "simple_name": simple,
            "kind": cb["kind"],
            "cb_type_name": cb_type_name,
            "type_decl": type_decl,
            "methods": methods,
        }
        cb_entries.append(entry)
        cb_by_java[cb["java_name"]] = entry

    method_bindings: list[dict[str, Any]] = []
    instantiable_classes: list[dict[str, Any]] = []
    imports_needed: dict[str, str] = {}

    concrete_classes = [
        cls
        for cls in report["classes"]
        if cls["kind"] in ("class", "abstract_class") and not cls["is_callback_candidate"]
    ]
    raw_method_counts: dict[str, int] = {}
    for cls in concrete_classes:
        for m in cls["methods"]:
            raw_method_counts[m["name"]] = raw_method_counts.get(m["name"], 0) + 1

    for cls in concrete_classes:
        if not cls["methods"] and not cls["constructors"]:
            continue
        simple = cls["simple_name"]
        imports_needed[cls["java_name"]] = simple
        has_no_arg_ctor = (
            cls["kind"] == "class"
            and any(len(c["params"]) == 0 for c in cls["constructors"])
        )
        has_instance_methods = any(not m["is_static"] for m in cls["methods"])
        instance_var = _to_camel(f"{simple}Instance")
        if has_instance_methods:
            instantiable_classes.append({
                "java_name": cls["java_name"],
                "simple_name": simple,
                "kind": cls["kind"],
                "instance_var": instance_var,
                "has_no_arg_ctor": has_no_arg_ctor,
                "constructors": cls["constructors"],
            })

        for m in cls["methods"]:
            base_fn = (
                _to_camel(f"{simple}_{m['name']}")
                if raw_method_counts.get(m["name"], 0) > 1
                else _to_camel(m["name"])
            )
            fn_name = _unique_name(base_fn, used_fn_names)
            fn_type_name = _unique_name(_to_pascal(fn_name), used_type_names)

            reg_cbs = [cb_java for cb_java in m.get("registers_callbacks", []) if cb_java in cb_by_java]
            for cb_java in reg_cbs:
                _collect_callback_param_imports(cb_by_java[cb_java], imports_needed)

            method_bindings.append({
                "class_java_name": cls["java_name"],
                "class_simple_name": simple,
                "instance_var": instance_var,
                "has_no_arg_ctor": has_no_arg_ctor,
                "method": m,
                "fn_name": fn_name,
                "fn_type_name": fn_type_name,
                "registered_callbacks": [cb_by_java[c] for c in reg_cbs],
                "is_stop_like": any(
                    tok in m["name"].lower()
                    for tok in ("stop", "unregister", "removelistener", "close", "release", "destroy")
                ),
            })

    # Ensure every detected callback interface gets at least one @UTSJS.keepAlive skeleton.
    bound_cb_javas = {
        cb["java_name"]
        for binding in method_bindings
        for cb in binding["registered_callbacks"]
    }
    unbound_callbacks = [cb for cb in cb_entries if cb["java_name"] not in bound_cb_javas]
    for cb in unbound_callbacks:
        _collect_callback_param_imports(cb, imports_needed)
        cb["skeleton_fn_name"] = _unique_name(_to_camel(f"register_{cb['simple_name']}"), used_fn_names)
        cb["skeleton_type_name"] = _unique_name(_to_pascal(cb["skeleton_fn_name"]), used_type_names)

    return {
        "cb_entries": cb_entries,
        "unbound_callbacks": unbound_callbacks,
        "instantiable_classes": instantiable_classes,
        "method_bindings": method_bindings,
        "imports_needed": imports_needed,
        "has_callbacks": bool(cb_entries),
        "reset_fn_name": _unique_name("invalidateSubscriptionGuard", used_fn_names) if cb_entries else None,
        "reset_type_name": _unique_name("InvalidateSubscriptionGuard", used_type_names) if cb_entries else None,
    }


def _render_interface_uts(report: dict[str, Any], plan: dict[str, Any]) -> str:
    lines: list[str] = [
        f"// Auto-generated uni-app UTS interface scaffold from {report['input']['filename']}",
        f"// Source SHA-256: {report['input']['sha256']}",
        "// Static bytecode inspection only; verify parameter names, nullability, and device behavior in HBuilderX.",
        "",
    ]

    for cb in plan["cb_entries"]:
        lines.append(cb["type_decl"])
    if plan["cb_entries"]:
        lines.append("")

    for binding in plan["method_bindings"]:
        m = binding["method"]
        if binding["registered_callbacks"]:
            cb_params: list[str] = []
            used_p: set[str] = set()
            cb_map = {cb["java_name"]: cb for cb in binding["registered_callbacks"]}
            for idx, p in enumerate(m["params"]):
                if p["java_type"] in cb_map:
                    pname = _unique_name("callback", used_p)
                    cb_params.append(f"{pname}: {cb_map[p['java_type']]['cb_type_name']}")
                else:
                    pname = _unique_name(_to_camel(p["name"] or f"arg{idx}"), used_p)
                    cb_params.append(f"{pname}: {_public_uts_type(p['descriptor'])}")
            sig = ", ".join(cb_params)
        else:
            sig = _format_params_ts(m["params"], cross_platform=True)
        lines.append(
            f"export type {binding['fn_type_name']} = ({sig}) => {_public_uts_type(m['return_descriptor'])}"
        )

    for cb in plan["unbound_callbacks"]:
        lines.append(
            f"export type {cb['skeleton_type_name']} = (callback: {cb['cb_type_name']}) => boolean"
        )

    if plan["reset_type_name"]:
        lines.append(f"export type {plan['reset_type_name']} = () => void")

    if not plan["cb_entries"] and not plan["method_bindings"]:
        lines.append("// No public Java/Kotlin SDK methods were detected in this archive.")
        lines.append("export type SdkBridgePlaceholder = () => void")

    lines.append("")
    return "\n".join(lines)


def _render_listener_anon_class(
    cb: dict[str, Any],
    *,
    indent: str = "  ",
    listener_var: str = "listener",
    callback_var: str = "callback",
    thread_safe_callbacks: bool = False,
    deferred_activation: bool = False,
) -> list[str]:
    simple = cb["simple_name"]
    is_single = len(cb["methods"]) == 1
    if cb["kind"] == "interface":
        header = f"{indent}const {listener_var} = new (class implements {simple} {{"
    else:
        header = f"{indent}const {listener_var} = new (class extends {simple} {{"
    lines = [header]
    for m in cb["methods"]:
        param_parts: list[str] = []
        arg_names: list[str] = []
        used_p: set[str] = set()
        if thread_safe_callbacks:
            used_p.update(("subscriptionId", "activeSubscriptionId", callback_var))
        if deferred_activation:
            used_p.add("registering")
        for idx, p in enumerate(m["params"]):
            pname = _unique_name(_to_camel(p["name"] or f"arg{idx}"), used_p)
            param_parts.append(f"{pname}: {p['uts_type']}")
            arg_names.append(pname)
        ret_type = m["return_uts_type"]
        lines.append(f"{indent}  override {m['name']}({', '.join(param_parts)}): {ret_type} {{")
        guard = "subscriptionId !== activeSubscriptionId"
        if deferred_activation:
            guard = "!registering && " + guard
        lines.append(f"{indent}    if ({guard}) {{")
        lines.append(f"{indent}      // Ignore stale callback emitted after stop()/onHide/re-subscription.")
        lines.append(f"{indent}      return" + (" null as any" if ret_type != "void" else ""))
        lines.append(f"{indent}    }}")
        args_str = ", ".join(arg_names)
        if is_single:
            call_expr = f"{callback_var}({args_str})"
        else:
            call_expr = f"{callback_var}.{m['name']}?.({args_str})"
        if ret_type == "void":
            if thread_safe_callbacks:
                lines.extend([
                    f'{indent}    UTSAndroid.getDispatcher("main").async((_) => {{',
                    f"{indent}      if (subscriptionId !== activeSubscriptionId) return",
                    f"{indent}      {call_expr}",
                    f"{indent}    }}, null)",
                ])
            else:
                lines.append(f"{indent}    {call_expr}")
        else:
            lines.append(f"{indent}    return {call_expr}")
        lines.append(f"{indent}  }}")
    lines.append(f"{indent}}})")
    return lines


def _render_index_uts(report: dict[str, Any], plan: dict[str, Any], *, thread_safe_callbacks: bool = False) -> str:
    manifest = report["manifest"]
    native = report["native_libs"]
    lines: list[str] = [
        f"// Auto-generated uni-app Android UTS bridge from {report['input']['filename']}",
        f"// Package: {manifest.get('package') or 'unknown'} | minSdkVersion: {manifest.get('min_sdk_version') or 'default'}",
        f"// 16 KB ELF status: {native['status']} ({native['summary']})",
        "// Unverified static scaffold: test custom debug base & lifecycle callbacks on an Android device.",
    ]
    if manifest["permissions"]:
        lines.append(f"// Detected permissions: {', '.join(manifest['permissions'])}")
    if native["status"] == "fail":
        lines.append(
            f"// WARNING: 16 KB page alignment failure in: {', '.join(native['failing_elf64_entries'])}"
        )
    lines.append("")

    for java_name, simple in sorted(plan["imports_needed"].items()):
        lines.append(f"import {simple} from '{java_name}'")
    if thread_safe_callbacks:
        lines.append("import { UTSAndroid } from 'io.dcloud.uts'")

    interface_imports: list[str] = []
    for cb in plan["cb_entries"]:
        interface_imports.append(cb["cb_type_name"])
    for binding in plan["method_bindings"]:
        interface_imports.append(binding["fn_type_name"])
    for cb in plan["unbound_callbacks"]:
        interface_imports.append(cb["skeleton_type_name"])
    if plan["reset_type_name"]:
        interface_imports.append(plan["reset_type_name"])
    if interface_imports:
        lines.append(f"import {{ {', '.join(interface_imports)} }} from '../interface.uts'")
    lines.append("")

    deferred = thread_safe_callbacks and any(
        b["registered_callbacks"] and b["method"]["return_descriptor"] == "Z"
        for b in plan["method_bindings"]
    )
    activate = ["  const subscriptionId = ++activeSubscriptionId"]
    invalidate = "  activeSubscriptionId += 1"
    if deferred:
        lines.extend([
            "// Reserve unique IDs without displacing the active listener on a rejected registration.",
            "let nextSubscriptionId: number = 0",
            "let activeSubscriptionId: number = 0",
            "",
        ])
        activate = ["  const subscriptionId = ++nextSubscriptionId", "  activeSubscriptionId = subscriptionId"]
        invalidate = "  activeSubscriptionId = ++nextSubscriptionId"
    elif plan["has_callbacks"]:
        lines.extend([
            "// Subscription-ID staleness guard:",
            "// Increment activeSubscriptionId on every registration and stop/unsubscribe call so",
            "// delayed native worker threads from prior subscriptions are discarded safely.",
            "let activeSubscriptionId: number = 0",
            "",
        ])

    for cls in plan["instantiable_classes"]:
        if cls["has_no_arg_ctor"]:
            lines.append(f"const {cls['instance_var']} = new {cls['simple_name']}()")
        else:
            ctor_hint = (
                f"constructors: {len(cls['constructors'])}"
                if cls["constructors"]
                else "no public no-arg constructor detected"
            )
            lines.append(
                f"// TODO: Initialize {cls['simple_name']} ({ctor_hint}) before calling instance methods."
            )
            lines.append(f"let {cls['instance_var']}: {cls['simple_name']} | null = null")
    if plan["instantiable_classes"]:
        lines.append("")

    for binding in plan["method_bindings"]:
        m = binding["method"]
        if binding["registered_callbacks"]:
            cb_map = {cb["java_name"]: cb for cb in binding["registered_callbacks"]}
            param_parts: list[str] = []
            call_args: list[str] = []
            used_p: set[str] = set()
            defer_activation = deferred and m["return_descriptor"] == "Z"
            if thread_safe_callbacks:
                used_p.update(("subscriptionId", "activeSubscriptionId"))
            if deferred:
                used_p.add("nextSubscriptionId")
            if defer_activation:
                used_p.update(("previousSubscriptionId", "registering", "accepted"))
            used_listeners: set[str] = used_p if thread_safe_callbacks else set()
            listener_specs: list[tuple[dict[str, Any], str, str]] = []
            for idx, p in enumerate(m["params"]):
                if p["java_type"] in cb_map:
                    cb_obj = cb_map[p["java_type"]]
                    cb_pname = _unique_name("callback", used_p)
                    listener_var = _unique_name("listener", used_listeners)
                    param_parts.append(f"{cb_pname}: {cb_obj['cb_type_name']}")
                    call_args.append(listener_var)
                    listener_specs.append((cb_obj, listener_var, cb_pname))
                else:
                    pname = _unique_name(_to_camel(p["name"] or f"arg{idx}"), used_p)
                    param_parts.append(f"{pname}: {_public_uts_type(p['descriptor'])}")
                    call_args.append(pname)

            ret_ts = _public_uts_type(m["return_descriptor"])
            lines.append("@UTSJS.keepAlive")
            lines.append(
                f"export function {binding['fn_name']}({', '.join(param_parts)}): {ret_ts} {{"
            )
            if defer_activation:
                lines.extend([
                    "  const previousSubscriptionId = activeSubscriptionId",
                    "  const subscriptionId = ++nextSubscriptionId",
                    "  let registering = true",
                ])
            else:
                lines.extend(activate)
            for cb_obj, listener_var, cb_pname in listener_specs:
                lines.extend(
                    _render_listener_anon_class(
                        cb_obj,
                        indent="  ",
                        listener_var=listener_var,
                        callback_var=cb_pname,
                        thread_safe_callbacks=thread_safe_callbacks,
                        deferred_activation=defer_activation,
                    )
                )
            target = (
                binding["class_simple_name"]
                if m["is_static"]
                else (
                    binding["instance_var"]
                    if binding["has_no_arg_ctor"]
                    else f"({binding['instance_var']}!)"
                )
            )
            call = f"{target}.{m['name']}({', '.join(call_args)})"
            if defer_activation:
                lines.extend([
                    "  try {",
                    f"    const accepted = {call}",
                    "    if (accepted && activeSubscriptionId === previousSubscriptionId) activeSubscriptionId = subscriptionId",
                    "    return accepted",
                    "  } finally {",
                    "    registering = false",
                    "  }",
                ])
            elif ret_ts == "void":
                lines.append(f"  {call}")
            else:
                lines.append(f"  return {call}")
            lines.append("}")
            lines.append("")
            continue

        param_parts = []
        call_args = []
        used_p = set()
        if thread_safe_callbacks and binding["is_stop_like"]:
            used_p.add("activeSubscriptionId")
            if deferred:
                used_p.add("nextSubscriptionId")
        for idx, p in enumerate(m["params"]):
            pname = _unique_name(_to_camel(p["name"] or f"arg{idx}"), used_p)
            param_parts.append(f"{pname}: {_public_uts_type(p['descriptor'])}")
            call_args.append(pname)
        ret_ts = _public_uts_type(m["return_descriptor"])
        lines.append(
            f"export const {binding['fn_name']}: {binding['fn_type_name']} = "
            f"({', '.join(param_parts)}): {ret_ts} => {{"
        )
        if binding["is_stop_like"] and plan["has_callbacks"]:
            lines.append("  // Advance subscriptionId first so any in-flight native callbacks become stale.")
            lines.append(invalidate)
        target = (
            binding["class_simple_name"]
            if m["is_static"]
            else (
                binding["instance_var"]
                if binding["has_no_arg_ctor"]
                else f"({binding['instance_var']}!)"
            )
        )
        call = f"{target}.{m['name']}({', '.join(call_args)})"
        if ret_ts == "void":
            lines.append(f"  {call}")
        else:
            lines.append(f"  return {call}")
        lines.append("}")
        lines.append("")

    for cb in plan["unbound_callbacks"]:
        method_names = [m["name"] for m in cb["methods"]] or ["callback"]
        lines.extend([
            f"// Skeleton for detected callback interface {cb['java_name']} ({', '.join(method_names)}).",
            "// Wire `listener` into your SDK registration call and keep @UTSJS.keepAlive + subscriptionId guard.",
            "@UTSJS.keepAlive",
            f"export function {cb['skeleton_fn_name']}(callback: {cb['cb_type_name']}): boolean {{",
            *activate,
            *_render_listener_anon_class(cb, indent="  ", thread_safe_callbacks=thread_safe_callbacks),
            f"  // TODO: Register `listener` with your SDK and return registration status.",
            "  return listener != null",
            "}",
            "",
        ])

    if plan["reset_fn_name"]:
        lines.extend([
            f"export const {plan['reset_fn_name']}: {plan['reset_type_name']} = (): void => {{",
            invalidate,
            "}",
            "",
        ])

    if not plan["cb_entries"] and not plan["method_bindings"]:
        lines.extend([
            "export function sdkBridgePlaceholder(): void {",
            "  // No public Java/Kotlin classes detected; add native calls manually.",
            "}",
            "",
        ])

    return "\n".join(lines)


def _render_generated_readme(plugin_id: str, report: dict[str, Any], *, thread_safe_callbacks: bool = False) -> str:
    manifest = report["manifest"]
    native = report["native_libs"]
    lines: list[str] = [
        f"# {plugin_id} (Generated UTS Scaffold)",
        "",
        f"Generated by `aar2uts` from `{report['input']['filename']}` (SHA-256: `{report['input']['sha256']}`).",
        "",
        "> **Unverified static scaffold**: Build a custom Android debug base in HBuilderX and verify callback lifecycle (`onHide`/`onUnload`) and native behavior on a physical Android device before shipping.",
        "",
        "## Inspected Archive Summary",
        "",
        f"- **Archive type**: `{report['input']['archive_type']}`",
        f"- **Package**: `{manifest.get('package') or 'none'}`",
        f"- **minSdkVersion**: `{manifest.get('min_sdk_version') or 'unspecified (scaffold defaulted config.json)'}`",
        f"- **Public classes**: `{report['summary']['public_class_count']}`",
        f"- **Callback/listener interfaces**: `{report['summary']['callback_interface_count']}`",
        f"- **16 KB ELF alignment**: `{native['status']}` — {native['summary']}",
        "",
    ]

    if native["status"] == "fail":
        lines.extend([
            "## 16 KB Alignment Warning",
            "",
            "The following 64-bit native libraries failed `PT_LOAD` `p_align >= 16384`:",
            "",
        ])
        for entry in native["failing_elf64_entries"]:
            lines.append(f"- `{entry}`")
        lines.append("")

    if manifest["permissions"]:
        lines.extend(["## Manifest Permissions", ""])
        for perm in manifest["permissions"]:
            lines.append(f"- `{perm}`")
        lines.append("")

    if manifest["services"] or manifest["receivers"]:
        lines.extend(["## Manifest Components", ""])
        for svc in manifest["services"]:
            lines.append(f"- Service `{svc['name']}` (exported=`{svc['exported']}`)")
        for rcv in manifest["receivers"]:
            lines.append(f"- Receiver `{rcv['name']}` (exported=`{rcv['exported']}`)")
        lines.append("")

    if report["callback_interfaces"]:
        lines.extend([
            "## Callback Interfaces & Staleness Guard",
            "",
            "Generated `utssdk/app-android/index.uts` wraps detected listener callbacks with `@UTSJS.keepAlive` and `activeSubscriptionId` checks so delayed worker callbacks fired after `stop` / `onHide` / `onUnload` are ignored.",
            "",
        ])
        for cb in report["callback_interfaces"]:
            lines.append(f"- `{cb['java_name']}` ({cb['kind']})")
        lines.append("")

    if thread_safe_callbacks:
        lines.extend([
            "## Optional main-dispatch template preview",
            "",
            "Target: uni-app Vue 3 Android / HBuilderX 5.07. uni-app x is not covered by this preview.",
            "Only direct single-method void interfaces with zero or String parameters are supported.",
            'Delivery uses `UTSAndroid.getDispatcher("main").async` and checks the captured subscription ID again inside the queued closure.',
            "Call `invalidateSubscriptionGuard()` from both `onHide` and `onUnload` before releasing the native listener; review inferred stop-method wiring.",
            "This changes delivery timing to asynchronous. Confirm the SDK permits that timing; static signatures cannot prove its threading contract.",
            "Receiver and SDK exceptions are not caught. Do not use this for synchronous return-value callbacks.",
            "The dispatcher API is present in the frozen 5.07 baseline; current DCloud docs deprecate it in favor of createWorker. This is not a latest-version compatibility claim.",
            "HBuilderX compilation and physical-device bridge behavior are unverified by generation. Deterministic scheduler tests are not runtime proof.",
            "https://doc.dcloud.net.cn/uni-app-x/plugin/uts-for-android.html#_2-4-线程环境差异",
            "https://doc.dcloud.net.cn/uni-app-x/uts/utsandroid.html#getdispatcher",
            "",
        ])

    lines.extend([
        "## Next Steps in HBuilderX",
        "",
        "1. Copy this plugin folder under your uni-app project's `uni_modules/` directory.",
        "2. Review `utssdk/app-android/config.json` (`minSdkVersion` and Maven `dependencies` if the SDK has transitive dependencies).",
        "3. Review `utssdk/interface.uts` and `utssdk/app-android/index.uts` (replace any `any` types or `TODO` constructor initializations).",
        "4. Build a custom Android debug base in HBuilderX and verify runtime permissions and callbacks on device.",
        "",
    ])
    return "\n".join(lines)


def _validate_thread_safe_callbacks(report: dict[str, Any]) -> None:
    classes = {cls["java_name"]: cls for cls in report["classes"]}
    callbacks = report["callback_interfaces"]
    unsupported = []
    for cb in callbacks:
        cls = classes[cb["java_name"]]
        methods = cb["methods"]
        if (cb["kind"] != "interface" or cls.get("interfaces") or cls.get("parser_engine") != "python"
                or len(methods) != 1 or methods[0]["return_descriptor"] != "V"
                or methods[0]["is_static"] or any(p["descriptor"] != "Ljava/lang/String;" for p in methods[0]["params"])):
            unsupported.append(cb["java_name"])
    if (not callbacks or unsupported or any("Skipped unreadable class" in warning for warning in report["warnings"])
            or any(cls["simple_name"] == "UTSAndroid" for cls in classes.values())):
        raise Aar2UtsError(E_ARGUMENT, "--thread-safe-callbacks preview supports only direct single-method void interfaces with zero or String parameters; unsupported/unknown callback surface: "
                          + (", ".join(unsupported) or "no fully supported surface"))


def generate_uts_plugin(
    archive_path: str | Path,
    output_dir: str | Path,
    *,
    plugin_id: str | None = None,
    use_javap: bool = False,
    thread_safe_callbacks: bool = False,
) -> dict[str, Any]:
    """Inspect archive and write a new uni-app UTS plugin directory without overwriting."""
    out_path = Path(output_dir)
    if out_path.exists() or out_path.is_symlink():
        raise Aar2UtsError(
            E_OUTPUT_EXISTS,
            f"Refusing to overwrite existing output path: {out_path}",
            path=str(out_path),
        )
    parent = out_path.parent
    if not parent.exists() or not parent.is_dir():
        raise Aar2UtsError(
            E_OUTPUT_PARENT,
            f"Output parent directory does not exist: {parent}",
            path=str(parent),
        )

    report, raw_bytes = read_and_inspect_archive(archive_path, use_javap=use_javap)
    if thread_safe_callbacks:
        _validate_thread_safe_callbacks(report)
    resolved_id = (
        validate_plugin_id(plugin_id)
        if plugin_id is not None
        else derive_plugin_id(report["input"]["filename"], report["manifest"].get("package"))
    )

    plan = _build_uts_plan(report)
    files_text: dict[str, str] = {
        "package.json": _render_package_json(resolved_id, report, thread_safe_callbacks=thread_safe_callbacks),
        "utssdk/interface.uts": _render_interface_uts(report, plan),
        "utssdk/app-android/config.json": _render_config_json(report),
        "utssdk/app-android/index.uts": _render_index_uts(report, plan, thread_safe_callbacks=thread_safe_callbacks),
        "README-generated.md": _render_generated_readme(resolved_id, report, thread_safe_callbacks=thread_safe_callbacks),
    }
    lib_rel = f"utssdk/app-android/libs/{report['input']['filename']}"

    try:
        out_path.mkdir(parents=False, exist_ok=False)
        (out_path / "utssdk" / "app-android" / "libs").mkdir(parents=True, exist_ok=False)
        for rel_path, content in files_text.items():
            target = out_path / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("x", encoding="utf-8", newline="\n") as fh:
                fh.write(content)
        with (out_path / lib_rel).open("xb") as fh:
            fh.write(raw_bytes)
    except OSError as exc:
        raise Aar2UtsError(
            E_IO,
            f"Failed while writing UTS scaffold to {out_path}: {exc}",
            path=str(out_path),
        ) from exc

    generated_files = sorted([*files_text.keys(), lib_rel])
    warnings = list(report["warnings"])
    if report["native_libs"]["status"] == "fail":
        warnings.append(report["native_libs"]["summary"])

    result = {
        "schema_version": 1,
        "tool": "aar2uts",
        "command": "generate",
        "status": "generated",
        "plugin_id": resolved_id,
        "output_dir": str(out_path.resolve()),
        "generated_files": generated_files,
        "input": report["input"],
        "summary": report["summary"],
        "native_libs": report["native_libs"],
        "warnings": warnings,
        "provenance": report["provenance"],
    }
    if thread_safe_callbacks:
        result["callback_dispatch"] = {
            "mode": "main_dispatch_preview", "target": "uni-app Vue 3 Android", "hbuilderx_baseline": "5.07",
            "sdk_thread_contract_verified": False, "hbuilderx_compiled": False, "device_verified": False,
        }
    return result
