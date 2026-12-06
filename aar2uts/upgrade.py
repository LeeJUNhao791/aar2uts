"""4-dimensional binary upgrade audit, read-only UTS patch preview, and droid-chaos draft generator."""

from __future__ import annotations

import difflib
import html
import json
from pathlib import Path
import re
from typing import Any

from . import __version__
from .elf_check import ELF_ABIS, PAGE_16K
from .errors import Aar2UtsError, E_ARGUMENT, E_IO, E_NOT_FOUND, E_OUTPUT_EXISTS, E_OUTPUT_PARENT
from .generator import (
    _build_uts_plan,
    _public_uts_type,
    _render_config_json,
    _render_index_uts,
    _render_interface_uts,
    _render_listener_anon_class,
    _to_camel,
    _unique_name,
    derive_plugin_id,
)
from .parser import scan_archive_for_upgrade

MAX_PLUGIN_FILE_BYTES = 4 * 1024 * 1024
HTML_CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"

_KNOWN_ABIS = frozenset(ELF_ABIS.values())
_CHAOS_PKG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$", re.ASCII)
_CHAOS_ACT_RE = re.compile(
    r"^(?:[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+/)?"
    r"\.?[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)*$",
    re.ASCII,
)
_CHAOS_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$", re.ASCII)
_EXPORT_TYPE_HEAD_RE = re.compile(r"^export\s+type\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")
_EXPORT_FN_HEAD_RE = re.compile(r"^export\s+(?:async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_EXPORT_CONST_HEAD_RE = re.compile(r"^export\s+const\s+([A-Za-z_][A-Za-z0-9_]*)\b")


def _validate_upgrade_out_dir(output_dir: str | Path) -> Path:
    raw = str(output_dir)
    if not raw or not raw.strip() or "\x00" in raw:
        raise Aar2UtsError(E_ARGUMENT, "Invalid --out directory path.")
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
    return out_path


def _read_plugin_dir_readonly(plugin_dir: str | Path | None) -> dict[str, Any]:
    if plugin_dir is None:
        return {
            "provided": False,
            "name": None,
            "interface_uts_present": False,
            "index_uts_present": False,
            "config_json_present": False,
            "interface_uts": None,
            "index_uts": None,
            "config_json": None,
        }

    raw = str(plugin_dir)
    if not raw.strip() or "\x00" in raw:
        raise Aar2UtsError(E_ARGUMENT, "Invalid --plugin-dir path.")
    root = Path(plugin_dir)
    if not root.exists():
        raise Aar2UtsError(E_NOT_FOUND, f"Plugin directory not found: {raw}", path=raw)
    if not root.is_dir():
        raise Aar2UtsError(E_NOT_FOUND, f"Plugin path is not a directory: {raw}", path=raw)

    iface_path = root / "utssdk" / "interface.uts"
    if not iface_path.is_file():
        raise Aar2UtsError(
            E_NOT_FOUND,
            f"Missing utssdk/interface.uts in --plugin-dir: {raw}",
            path=str(iface_path),
        )

    def _read_limited_text(path: Path) -> str:
        try:
            size = path.stat().st_size
            if size > MAX_PLUGIN_FILE_BYTES:
                raise Aar2UtsError(
                    E_IO,
                    f"Plugin file exceeds max size ({size} > {MAX_PLUGIN_FILE_BYTES} bytes).",
                    path=path.name,
                )
            return path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise Aar2UtsError(E_IO, f"Could not read plugin file {path.name}: {exc}", path=path.name) from exc

    index_path = root / "utssdk" / "app-android" / "index.uts"
    config_path = root / "utssdk" / "app-android" / "config.json"

    return {
        "provided": True,
        "name": root.name,
        "interface_uts_present": True,
        "index_uts_present": index_path.is_file(),
        "config_json_present": config_path.is_file(),
        "interface_uts": _read_limited_text(iface_path),
        "index_uts": _read_limited_text(index_path) if index_path.is_file() else None,
        "config_json": _read_limited_text(config_path) if config_path.is_file() else None,
    }


def _diff_native_and_page_size(
    old_libs: dict[tuple[str, str], dict[str, Any]],
    new_libs: dict[tuple[str, str], dict[str, Any]],
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    breaking: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []

    old_elf64_count = sum(1 for lib in old_libs.values() if lib["elf_class"] == 64)
    new_elf64_count = sum(1 for lib in new_libs.values() if lib["elf_class"] == 64)
    old_elf32_count = sum(1 for lib in old_libs.values() if lib["elf_class"] == 32)
    new_elf32_count = sum(1 for lib in new_libs.values() if lib["elf_class"] == 32)

    if not old_libs and not new_libs:
        page_report = {
            "status": "no_64bit_native_libs",
            "note": "No 64-bit native libraries found in old or new archive (0 ELF64 entries, 0 .so entries).",
            "page_size_bytes": PAGE_16K,
            "elf64_count": {"old": 0, "new": 0},
            "elf32_count": {"old": 0, "new": 0},
            "regressions": [],
            "new_unaligned_libraries": [],
            "preexisting_unaligned": [],
            "invalid_libraries": [],
            "improved_libraries": [],
            "libraries": {"old": [], "new": []},
        }
        jni_report = {
            "status": "not_applicable",
            "note": "No native .so libraries present in either archive.",
            "old_abis": [],
            "new_abis": [],
            "removed_abis": [],
            "added_abis": [],
            "removed_libraries": [],
            "added_libraries": [],
            "removed_jni_symbols": [],
            "added_jni_symbols": [],
            "removed_exported_symbols": [],
            "added_exported_symbols": [],
            "abi_mismatches": [],
            "libraries": {"old": [], "new": []},
        }
        return page_report, jni_report, breaking, warnings

    old_abis = sorted({abi for abi, _ in old_libs})
    new_abis = sorted({abi for abi, _ in new_libs})
    removed_abis = sorted(set(old_abis) - set(new_abis))
    added_abis = sorted(set(new_abis) - set(old_abis))

    for abi in removed_abis:
        affected = sorted(lib for a, lib in old_libs if a == abi)
        breaking.append({
            "dimension": "native_jni",
            "code": "REMOVED_ABI",
            "subject": abi,
            "message": f"Native ABI {abi} was removed (affected: {', '.join(affected)}).",
            "details": {"abi": abi, "libraries": affected},
        })

    removed_libraries: list[dict[str, Any]] = []
    added_libraries: list[dict[str, Any]] = []
    removed_jni_symbols: list[dict[str, Any]] = []
    added_jni_symbols: list[dict[str, Any]] = []
    removed_exported_symbols: list[dict[str, Any]] = []
    added_exported_symbols: list[dict[str, Any]] = []
    abi_mismatches: list[dict[str, Any]] = []

    regressions: list[dict[str, Any]] = []
    new_unaligned_libraries: list[dict[str, Any]] = []
    preexisting_unaligned: list[dict[str, Any]] = []
    invalid_libraries: list[dict[str, Any]] = []
    improved_libraries: list[dict[str, Any]] = []

    for key in sorted(new_libs):
        lib = new_libs[key]
        if lib["status"] == "invalid_elf":
            item = {
                "abi": lib["abi"],
                "library": lib["library"],
                "entry": lib["entry"],
                "error": lib.get("error", "Invalid ELF binary."),
            }
            invalid_libraries.append(item)
            breaking.append({
                "dimension": "page_size_16kb",
                "code": "INVALID_ELF",
                "subject": lib["entry"],
                "message": f"Invalid ELF binary in {lib['entry']}: {item['error']}",
                "details": item,
            })
            continue

        if lib["abi"] in _KNOWN_ABIS and lib["detected_abi"] != lib["abi"]:
            item = {
                "entry": lib["entry"],
                "expected_abi": lib["abi"],
                "detected_abi": lib["detected_abi"],
                "elf_class": lib["elf_class"],
                "e_machine": lib["e_machine"],
            }
            abi_mismatches.append(item)
            breaking.append({
                "dimension": "native_jni",
                "code": "ABI_MISMATCH",
                "subject": lib["entry"],
                "message": (
                    f"{lib['entry']} declares ABI {lib['abi']} by directory path, "
                    f"but ELF header identifies {lib['detected_abi'] or ('machine=' + str(lib['e_machine']))}."
                ),
                "details": item,
            })

    for key in sorted(old_libs):
        abi, lib_name = key
        old_lib = old_libs[key]
        if key not in new_libs:
            item = {"abi": abi, "library": lib_name, "entry": old_lib["entry"]}
            removed_libraries.append(item)
            if abi not in removed_abis:
                breaking.append({
                    "dimension": "native_jni",
                    "code": "REMOVED_NATIVE_LIBRARY",
                    "subject": f"{abi}/{lib_name}",
                    "message": f"Native library {lib_name} for ABI {abi} was removed.",
                    "details": item,
                })
            continue

        new_lib = new_libs[key]
        old_jni = set(old_lib["jni_symbols"])
        new_jni = set(new_lib["jni_symbols"])
        for sym in sorted(old_jni - new_jni):
            item = {"abi": abi, "library": lib_name, "symbol": sym}
            removed_jni_symbols.append(item)
            breaking.append({
                "dimension": "native_jni",
                "code": "REMOVED_JNI_SYMBOL",
                "subject": f"{abi}/{lib_name}:{sym}",
                "message": f"Exported JNI symbol {sym} was removed from {abi}/{lib_name}.",
                "details": item,
            })
        for sym in sorted(new_jni - old_jni):
            added_jni_symbols.append({"abi": abi, "library": lib_name, "symbol": sym})

        old_other = set(old_lib["non_jni_symbols"])
        new_other = set(new_lib["non_jni_symbols"])
        for sym in sorted(old_other - new_other):
            item = {"abi": abi, "library": lib_name, "symbol": sym}
            removed_exported_symbols.append(item)
            warnings.append({
                "dimension": "native_jni",
                "code": "REMOVED_EXPORTED_SYMBOL",
                "subject": f"{abi}/{lib_name}:{sym}",
                "message": f"Non-JNI exported function {sym} was removed from {abi}/{lib_name}.",
                "details": item,
            })
        for sym in sorted(new_other - old_other):
            added_exported_symbols.append({"abi": abi, "library": lib_name, "symbol": sym})

        if new_lib["status"] == "invalid_elf":
            continue

        if old_lib["elf_class"] == 64 and new_lib["elf_class"] == 64:
            if old_lib["aligned_16k"] and not new_lib["aligned_16k"]:
                item = {
                    "abi": abi,
                    "library": lib_name,
                    "entry": new_lib["entry"],
                    "old_min_p_align": old_lib["min_p_align"],
                    "new_min_p_align": new_lib["min_p_align"],
                    "issues": new_lib["alignment_issues"],
                }
                regressions.append(item)
                breaking.append({
                    "dimension": "page_size_16kb",
                    "code": "PAGE_SIZE_16KB_REGRESSION",
                    "subject": f"{abi}/{lib_name}",
                    "message": (
                        f"16 KB alignment regression in {abi}/{lib_name}: "
                        f"PT_LOAD p_align regressed {old_lib['min_p_align']} -> {new_lib['min_p_align']}."
                    ),
                    "details": item,
                })
            elif not old_lib["aligned_16k"] and not new_lib["aligned_16k"]:
                item = {
                    "abi": abi,
                    "library": lib_name,
                    "entry": new_lib["entry"],
                    "old_min_p_align": old_lib["min_p_align"],
                    "new_min_p_align": new_lib["min_p_align"],
                    "issues": new_lib["alignment_issues"],
                }
                preexisting_unaligned.append(item)
                warnings.append({
                    "dimension": "page_size_16kb",
                    "code": "PREEXISTING_UNALIGNED_64BIT_SO",
                    "subject": f"{abi}/{lib_name}",
                    "message": (
                        f"64-bit library {abi}/{lib_name} remains unaligned for 16 KB pages "
                        f"(p_align={new_lib['min_p_align']} in both old and new)."
                    ),
                    "details": item,
                })
            elif not old_lib["aligned_16k"] and new_lib["aligned_16k"]:
                improved_libraries.append({
                    "abi": abi,
                    "library": lib_name,
                    "entry": new_lib["entry"],
                    "old_min_p_align": old_lib["min_p_align"],
                    "new_min_p_align": new_lib["min_p_align"],
                })
        elif old_lib["elf_class"] != 64 and new_lib["elf_class"] == 64 and not new_lib["aligned_16k"]:
            item = {
                "abi": abi,
                "library": lib_name,
                "entry": new_lib["entry"],
                "new_min_p_align": new_lib["min_p_align"],
                "issues": new_lib["alignment_issues"],
            }
            new_unaligned_libraries.append(item)
            breaking.append({
                "dimension": "page_size_16kb",
                "code": "NEW_UNALIGNED_64BIT_SO",
                "subject": f"{abi}/{lib_name}",
                "message": (
                    f"Newly 64-bit library {abi}/{lib_name} has PT_LOAD p_align "
                    f"{new_lib['min_p_align']} (< 16384)."
                ),
                "details": item,
            })

    for key in sorted(new_libs):
        if key in old_libs:
            continue
        abi, lib_name = key
        new_lib = new_libs[key]
        added_libraries.append({"abi": abi, "library": lib_name, "entry": new_lib["entry"]})
        if new_lib["status"] != "invalid_elf" and new_lib["elf_class"] == 64 and not new_lib["aligned_16k"]:
            item = {
                "abi": abi,
                "library": lib_name,
                "entry": new_lib["entry"],
                "new_min_p_align": new_lib["min_p_align"],
                "issues": new_lib["alignment_issues"],
            }
            new_unaligned_libraries.append(item)
            breaking.append({
                "dimension": "page_size_16kb",
                "code": "NEW_UNALIGNED_64BIT_SO",
                "subject": f"{abi}/{lib_name}",
                "message": (
                    f"Newly introduced 64-bit library {abi}/{lib_name} has PT_LOAD p_align "
                    f"{new_lib['min_p_align']} (< 16384)."
                ),
                "details": item,
            })

    jni_breaking = any(item["dimension"] == "native_jni" for item in breaking)
    page_breaking = any(item["dimension"] == "page_size_16kb" for item in breaking)
    any_elf64 = (old_elf64_count + new_elf64_count) > 0

    def _serialize_jni(lib: dict[str, Any]) -> dict[str, Any]:
        return {
            "entry": lib["entry"],
            "sha256": lib.get("sha256"),
            "abi": lib["abi"],
            "library": lib["library"],
            "detected_abi": lib["detected_abi"],
            "elf_class": lib["elf_class"],
            "section_headers_present": lib["section_headers_present"],
            "jni_symbols": lib["jni_symbols"],
            "exported_function_count": len(lib["exported_symbols"]),
        }

    def _serialize_page(lib: dict[str, Any]) -> dict[str, Any]:
        return {
            "entry": lib["entry"],
            "sha256": lib.get("sha256"),
            "abi": lib["abi"],
            "library": lib["library"],
            "elf_class": lib["elf_class"],
            "min_p_align": lib["min_p_align"],
            "pt_load_count": lib["pt_load_count"],
            "aligned_16k": lib["aligned_16k"],
            "status": lib["status"],
            "alignment_issues": lib["alignment_issues"],
        }

    if page_breaking:
        page_status = "breaking"
        page_note = None
    elif not any_elf64:
        page_status = "no_64bit_native_libs"
        page_note = (
            f"No 64-bit native libraries found (old ELF64={old_elf64_count}, new ELF64={new_elf64_count}; "
            f"ELF32 old={old_elf32_count}, new={new_elf32_count})."
        )
    else:
        page_status = "compatible"
        page_note = None

    page_report = {
        "status": page_status,
        "note": page_note,
        "page_size_bytes": PAGE_16K,
        "elf64_count": {"old": old_elf64_count, "new": new_elf64_count},
        "elf32_count": {"old": old_elf32_count, "new": new_elf32_count},
        "regressions": regressions,
        "new_unaligned_libraries": new_unaligned_libraries,
        "preexisting_unaligned": preexisting_unaligned,
        "invalid_libraries": invalid_libraries,
        "improved_libraries": improved_libraries,
        "libraries": {
            "old": [_serialize_page(old_libs[k]) for k in sorted(old_libs) if old_libs[k]["elf_class"] == 64 or old_libs[k]["status"] == "invalid_elf"],
            "new": [_serialize_page(new_libs[k]) for k in sorted(new_libs) if new_libs[k]["elf_class"] == 64 or new_libs[k]["status"] == "invalid_elf"],
        },
    }

    jni_report = {
        "status": "breaking" if jni_breaking else "compatible",
        "old_abis": old_abis,
        "new_abis": new_abis,
        "removed_abis": removed_abis,
        "added_abis": added_abis,
        "removed_libraries": removed_libraries,
        "added_libraries": added_libraries,
        "removed_jni_symbols": removed_jni_symbols,
        "added_jni_symbols": added_jni_symbols,
        "removed_exported_symbols": removed_exported_symbols,
        "added_exported_symbols": added_exported_symbols,
        "abi_mismatches": abi_mismatches,
        "libraries": {
            "old": [_serialize_jni(old_libs[k]) for k in sorted(old_libs)],
            "new": [_serialize_jni(new_libs[k]) for k in sorted(new_libs)],
        },
    }
    return page_report, jni_report, breaking, warnings


def _diff_jvm_surface(
    old_jvm: dict[str, Any],
    new_jvm: dict[str, Any],
) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    breaking: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []

    old_sources = old_jvm["sources"]
    new_sources = new_jvm["sources"]
    old_dex = old_jvm["dex_files"]
    new_dex = new_jvm["dex_files"]

    if (not old_sources or not new_sources) and (old_dex or new_dex):
        return (
            {
                "status": "not_applicable",
                "note": "Archive contains DEX bytecode without classes.jar/.class entries; JVM .class diff skipped.",
                "old_sources": old_sources,
                "new_sources": new_sources,
                "old_public_class_count": 0,
                "new_public_class_count": 0,
                "removed_classes": [],
                "added_classes": [],
                "removed_methods": [],
                "signature_changed_methods": [],
                "added_methods": [],
                "removed_fields": [],
                "changed_fields": [],
                "added_fields": [],
                "class_modifier_changes": [],
            },
            breaking,
            warnings,
        )

    if not old_sources and not new_sources:
        return (
            {
                "status": "not_applicable",
                "note": "Neither archive contains classes.jar or JVM .class entries.",
                "old_sources": [],
                "new_sources": [],
                "old_public_class_count": 0,
                "new_public_class_count": 0,
                "removed_classes": [],
                "added_classes": [],
                "removed_methods": [],
                "signature_changed_methods": [],
                "added_methods": [],
                "removed_fields": [],
                "changed_fields": [],
                "added_fields": [],
                "class_modifier_changes": [],
            },
            breaking,
            warnings,
        )

    old_public = {name: cls for name, cls in old_jvm["classes"].items() if cls["is_public"]}
    new_public = {name: cls for name, cls in new_jvm["classes"].items() if cls["is_public"]}

    removed_classes: list[dict[str, Any]] = []
    added_classes: list[str] = []
    removed_methods: list[dict[str, Any]] = []
    signature_changed_methods: list[dict[str, Any]] = []
    added_methods: list[dict[str, Any]] = []
    removed_fields: list[dict[str, Any]] = []
    changed_fields: list[dict[str, Any]] = []
    added_fields: list[dict[str, Any]] = []
    class_modifier_changes: list[dict[str, Any]] = []

    def _member_dict(cls_name: str, m: dict[str, Any]) -> dict[str, Any]:
        return {
            "class": cls_name,
            "name": m["name"],
            "descriptor": m["descriptor"],
            "visibility": m["visibility"],
            "static": m["is_static"],
        }

    for cls_name in sorted(old_public):
        old_cls = old_public[cls_name]
        if cls_name not in new_public:
            demoted = cls_name in new_jvm["classes"]
            item = {"class": cls_name, "reason": "visibility_narrowed" if demoted else "removed"}
            removed_classes.append(item)
            breaking.append({
                "dimension": "jvm_api",
                "code": "REMOVED_PUBLIC_CLASS",
                "subject": cls_name,
                "message": (
                    f"Public class {cls_name} became non-public ({new_jvm['classes'][cls_name]['visibility']})."
                    if demoted
                    else f"Public class {cls_name} was removed."
                ),
                "details": item,
            })
            continue

        new_cls = new_public[cls_name]
        if old_cls["is_interface"] != new_cls["is_interface"]:
            item = {
                "class": cls_name,
                "change": "kind_changed",
                "old": "interface" if old_cls["is_interface"] else "class",
                "new": "interface" if new_cls["is_interface"] else "class",
            }
            class_modifier_changes.append(item)
            breaking.append({
                "dimension": "jvm_api",
                "code": "CLASS_KIND_CHANGED",
                "subject": cls_name,
                "message": f"{cls_name} changed from {item['old']} to {item['new']}.",
                "details": item,
            })
        if not old_cls["is_final"] and new_cls["is_final"]:
            item = {"class": cls_name, "change": "made_final"}
            class_modifier_changes.append(item)
            breaking.append({
                "dimension": "jvm_api",
                "code": "CLASS_MADE_FINAL",
                "subject": cls_name,
                "message": f"Public class {cls_name} became final, breaking subclassing.",
                "details": item,
            })
        if not old_cls["is_abstract"] and new_cls["is_abstract"] and not new_cls["is_interface"]:
            item = {"class": cls_name, "change": "made_abstract"}
            class_modifier_changes.append(item)
            breaking.append({
                "dimension": "jvm_api",
                "code": "CLASS_MADE_ABSTRACT",
                "subject": cls_name,
                "message": f"Public class {cls_name} became abstract, breaking direct instantiation.",
                "details": item,
            })
        if old_cls["super_class"] != new_cls["super_class"]:
            item = {
                "class": cls_name,
                "change": "superclass_changed",
                "old": old_cls["super_class"],
                "new": new_cls["super_class"],
            }
            class_modifier_changes.append(item)
            breaking.append({
                "dimension": "jvm_api",
                "code": "SUPERCLASS_CHANGED",
                "subject": cls_name,
                "message": f"Public class {cls_name} changed superclass from {old_cls['super_class']} to {new_cls['super_class']}.",
                "details": item,
            })
        removed_ifaces = sorted(set(old_cls["interfaces"]) - set(new_cls["interfaces"]))
        if removed_ifaces:
            item = {"class": cls_name, "change": "removed_interfaces", "interfaces": removed_ifaces}
            class_modifier_changes.append(item)
            breaking.append({
                "dimension": "jvm_api",
                "code": "REMOVED_INTERFACE",
                "subject": cls_name,
                "message": f"Public class {cls_name} removed implemented interface(s): {', '.join(removed_ifaces)}.",
                "details": item,
            })

        old_m_map = {(m["name"], m["descriptor"]): m for m in old_cls["methods"]}
        new_m_map = {(m["name"], m["descriptor"]): m for m in new_cls["methods"]}
        old_by_name: dict[str, set[str]] = {}
        new_by_name: dict[str, set[str]] = {}
        for m_name, m_desc in old_m_map:
            old_by_name.setdefault(m_name, set()).add(m_desc)
        for m_name, m_desc in new_m_map:
            new_by_name.setdefault(m_name, set()).add(m_desc)

        for key in sorted(old_m_map):
            old_m = old_m_map[key]
            m_name, m_desc = key
            if key in new_m_map:
                new_m = new_m_map[key]
                if old_m["visibility"] == "public" and new_m["visibility"] == "protected":
                    item = {
                        **_member_dict(cls_name, old_m),
                        "change": "visibility_narrowed",
                        "old_visibility": old_m["visibility"],
                        "new_visibility": new_m["visibility"],
                    }
                    removed_methods.append(item)
                    breaking.append({
                        "dimension": "jvm_api",
                        "code": "METHOD_VISIBILITY_NARROWED",
                        "subject": f"{cls_name}.{m_name}:{m_desc}",
                        "message": f"Method {cls_name}.{m_name}{m_desc} narrowed from public to protected.",
                        "details": item,
                    })
                elif old_m["is_static"] != new_m["is_static"]:
                    item = {
                        **_member_dict(cls_name, old_m),
                        "change": "static_changed",
                        "old_static": old_m["is_static"],
                        "new_static": new_m["is_static"],
                    }
                    removed_methods.append(item)
                    breaking.append({
                        "dimension": "jvm_api",
                        "code": "METHOD_STATIC_CHANGED",
                        "subject": f"{cls_name}.{m_name}:{m_desc}",
                        "message": f"Method {cls_name}.{m_name}{m_desc} changed static modifier ({old_m['is_static']} -> {new_m['is_static']}).",
                        "details": item,
                    })
                elif (
                    not old_m["is_final"]
                    and new_m["is_final"]
                    and not new_cls["is_final"]
                    and not new_m["is_static"]
                    and m_name != "<init>"
                ):
                    item = {**_member_dict(cls_name, old_m), "change": "made_final"}
                    removed_methods.append(item)
                    breaking.append({
                        "dimension": "jvm_api",
                        "code": "METHOD_MADE_FINAL",
                        "subject": f"{cls_name}.{m_name}:{m_desc}",
                        "message": f"Overridable method {cls_name}.{m_name}{m_desc} became final.",
                        "details": item,
                    })
                elif not old_m["is_abstract"] and new_m["is_abstract"] and not new_cls["is_interface"]:
                    item = {**_member_dict(cls_name, old_m), "change": "made_abstract"}
                    removed_methods.append(item)
                    breaking.append({
                        "dimension": "jvm_api",
                        "code": "METHOD_MADE_ABSTRACT",
                        "subject": f"{cls_name}.{m_name}:{m_desc}",
                        "message": f"Concrete method {cls_name}.{m_name}{m_desc} became abstract.",
                        "details": item,
                    })
                continue

            new_only_descs = sorted(new_by_name.get(m_name, set()) - old_by_name.get(m_name, set()))
            if new_only_descs:
                item = {
                    **_member_dict(cls_name, old_m),
                    "old_descriptor": m_desc,
                    "candidate_new_descriptors": new_only_descs,
                }
                signature_changed_methods.append(item)
                breaking.append({
                    "dimension": "jvm_api",
                    "code": "METHOD_SIGNATURE_CHANGED",
                    "subject": f"{cls_name}.{m_name}:{m_desc}",
                    "message": (
                        f"Method signature changed for {cls_name}.{m_name}: "
                        f"{m_desc} -> {', '.join(new_only_descs)}."
                    ),
                    "details": item,
                })
            else:
                item = {**_member_dict(cls_name, old_m), "reason": "removed"}
                removed_methods.append(item)
                breaking.append({
                    "dimension": "jvm_api",
                    "code": "REMOVED_PUBLIC_METHOD",
                    "subject": f"{cls_name}.{m_name}:{m_desc}",
                    "message": f"Exported {old_m['visibility']} method {cls_name}.{m_name}{m_desc} was removed.",
                    "details": item,
                })

        for key in sorted(new_m_map):
            if key in old_m_map:
                continue
            new_m = new_m_map[key]
            added_methods.append(_member_dict(cls_name, new_m))
            if new_cls["is_interface"] and new_m["is_abstract"]:
                item = {**_member_dict(cls_name, new_m), "reason": "interface_abstract_method_added"}
                breaking.append({
                    "dimension": "jvm_api",
                    "code": "INTERFACE_ABSTRACT_METHOD_ADDED",
                    "subject": f"{cls_name}.{new_m['name']}:{new_m['descriptor']}",
                    "message": (
                        f"Abstract method {cls_name}.{new_m['name']}{new_m['descriptor']} was added "
                        "to public interface, breaking existing implementors."
                    ),
                    "details": item,
                })

        old_f_map = {f["name"]: f for f in old_cls["fields"]}
        new_f_map = {f["name"]: f for f in new_cls["fields"]}
        for f_name in sorted(old_f_map):
            old_f = old_f_map[f_name]
            if f_name not in new_f_map:
                item = {**_member_dict(cls_name, old_f), "reason": "removed"}
                removed_fields.append(item)
                breaking.append({
                    "dimension": "jvm_api",
                    "code": "REMOVED_PUBLIC_FIELD",
                    "subject": f"{cls_name}.{f_name}:{old_f['descriptor']}",
                    "message": f"Exported {old_f['visibility']} field {cls_name}.{f_name} ({old_f['descriptor']}) was removed.",
                    "details": item,
                })
                continue

            new_f = new_f_map[f_name]
            if old_f["descriptor"] != new_f["descriptor"]:
                item = {
                    **_member_dict(cls_name, old_f),
                    "change": "type_changed",
                    "old_descriptor": old_f["descriptor"],
                    "new_descriptor": new_f["descriptor"],
                }
                changed_fields.append(item)
                breaking.append({
                    "dimension": "jvm_api",
                    "code": "FIELD_TYPE_CHANGED",
                    "subject": f"{cls_name}.{f_name}",
                    "message": f"Field {cls_name}.{f_name} changed type from {old_f['descriptor']} to {new_f['descriptor']}.",
                    "details": item,
                })
            elif old_f["visibility"] == "public" and new_f["visibility"] == "protected":
                item = {
                    **_member_dict(cls_name, old_f),
                    "change": "visibility_narrowed",
                    "old_visibility": old_f["visibility"],
                    "new_visibility": new_f["visibility"],
                }
                changed_fields.append(item)
                breaking.append({
                    "dimension": "jvm_api",
                    "code": "FIELD_VISIBILITY_NARROWED",
                    "subject": f"{cls_name}.{f_name}",
                    "message": f"Field {cls_name}.{f_name} narrowed from public to protected.",
                    "details": item,
                })
            elif old_f["is_static"] != new_f["is_static"]:
                item = {
                    **_member_dict(cls_name, old_f),
                    "change": "static_changed",
                    "old_static": old_f["is_static"],
                    "new_static": new_f["is_static"],
                }
                changed_fields.append(item)
                breaking.append({
                    "dimension": "jvm_api",
                    "code": "FIELD_STATIC_CHANGED",
                    "subject": f"{cls_name}.{f_name}",
                    "message": f"Field {cls_name}.{f_name} changed static modifier ({old_f['is_static']} -> {new_f['is_static']}).",
                    "details": item,
                })
            elif not old_f["is_final"] and new_f["is_final"]:
                item = {**_member_dict(cls_name, old_f), "change": "made_final"}
                changed_fields.append(item)
                breaking.append({
                    "dimension": "jvm_api",
                    "code": "FIELD_MADE_FINAL",
                    "subject": f"{cls_name}.{f_name}",
                    "message": f"Mutable field {cls_name}.{f_name} became final.",
                    "details": item,
                })

        for f_name in sorted(new_f_map):
            if f_name not in old_f_map:
                added_fields.append(_member_dict(cls_name, new_f_map[f_name]))

    for cls_name in sorted(new_public):
        if cls_name not in old_public:
            added_classes.append(cls_name)

    report = {
        "status": "breaking" if breaking else "compatible",
        "note": None,
        "old_sources": old_sources,
        "new_sources": new_sources,
        "old_public_class_count": len(old_public),
        "new_public_class_count": len(new_public),
        "removed_classes": removed_classes,
        "added_classes": added_classes,
        "removed_methods": removed_methods,
        "signature_changed_methods": signature_changed_methods,
        "added_methods": added_methods,
        "removed_fields": removed_fields,
        "changed_fields": changed_fields,
        "added_fields": added_fields,
        "class_modifier_changes": class_modifier_changes,
    }
    return report, breaking, warnings


def _diff_manifest_surface(
    old_manifest: dict[str, Any],
    new_manifest: dict[str, Any],
    *,
    allow_permission_additions: bool = False,
) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    breaking: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []

    if not old_manifest["present"] or not new_manifest["present"]:
        return (
            {
                "status": "not_applicable",
                "note": "AndroidManifest.xml absent in one or both archives.",
                "old_format": old_manifest["format"],
                "new_format": new_manifest["format"],
                "old_package": old_manifest.get("package"),
                "new_package": new_manifest.get("package"),
                "sdk_versions": {
                    "old": {
                        "min_sdk_version": old_manifest.get("min_sdk_version"),
                        "target_sdk_version": old_manifest.get("target_sdk_version"),
                    },
                    "new": {
                        "min_sdk_version": new_manifest.get("min_sdk_version"),
                        "target_sdk_version": new_manifest.get("target_sdk_version"),
                    },
                    "min_sdk_increased": False,
                    "target_sdk_shifted": False,
                },
                "added_permissions": [],
                "removed_permissions": [],
                "added_exported_components": [],
                "removed_exported_components": [],
            },
            breaking,
            warnings,
        )

    old_perms = set(old_manifest["permissions"])
    new_perms = set(new_manifest["permissions"])
    added_permissions = sorted(new_perms - old_perms)
    removed_permissions = sorted(old_perms - new_perms)

    for perm in added_permissions:
        if allow_permission_additions:
            warnings.append({
                "dimension": "manifest",
                "code": "ADDED_PERMISSION_ALLOWED",
                "subject": perm,
                "message": f"Manifest added <uses-permission> {perm} (allowed by --allow-permission-additions).",
                "details": {"permission": perm, "allowed": True},
            })
        else:
            breaking.append({
                "dimension": "manifest",
                "code": "ADDED_PERMISSION",
                "subject": perm,
                "message": f"Manifest added new <uses-permission> {perm}.",
                "details": {"permission": perm},
            })

    old_exported = {(c["type"], c["name"]): c for c in old_manifest["exported_components"]}
    new_exported = {(c["type"], c["name"]): c for c in new_manifest["exported_components"]}
    added_exported: list[dict[str, Any]] = []
    removed_exported: list[dict[str, Any]] = []

    for key in sorted(new_exported.keys() - old_exported.keys()):
        comp = new_exported[key]
        item = {"type": comp["type"], "name": comp["name"]}
        added_exported.append(item)
        breaking.append({
            "dimension": "manifest",
            "code": "ADDED_EXPORTED_COMPONENT",
            "subject": f"{comp['type']}:{comp['name']}",
            "message": f"Manifest has newly exported=\"true\" {comp['type']} {comp['name']}.",
            "details": item,
        })

    for key in sorted(old_exported.keys() - new_exported.keys()):
        comp = old_exported[key]
        removed_exported.append({"type": comp["type"], "name": comp["name"]})

    old_min = old_manifest.get("min_sdk_version")
    new_min = new_manifest.get("min_sdk_version")
    old_target = old_manifest.get("target_sdk_version")
    new_target = new_manifest.get("target_sdk_version")

    min_sdk_increased = isinstance(old_min, int) and isinstance(new_min, int) and new_min > old_min
    if min_sdk_increased:
        breaking.append({
            "dimension": "manifest",
            "code": "MIN_SDK_INCREASED",
            "subject": "minSdkVersion",
            "message": f"minSdkVersion increased from {old_min} to {new_min}.",
            "details": {"old": old_min, "new": new_min},
        })
    elif old_min is None and new_min is not None:
        warnings.append({
            "dimension": "manifest",
            "code": "MIN_SDK_ADDED",
            "subject": "minSdkVersion",
            "message": f"minSdkVersion newly declared as {new_min}.",
            "details": {"old": None, "new": new_min},
        })
    elif isinstance(old_min, int) and isinstance(new_min, int) and new_min < old_min:
        warnings.append({
            "dimension": "manifest",
            "code": "MIN_SDK_DECREASED",
            "subject": "minSdkVersion",
            "message": f"minSdkVersion lowered from {old_min} to {new_min}.",
            "details": {"old": old_min, "new": new_min},
        })

    target_sdk_shifted = old_target != new_target
    if target_sdk_shifted:
        warnings.append({
            "dimension": "manifest",
            "code": "TARGET_SDK_SHIFTED",
            "subject": "targetSdkVersion",
            "message": f"targetSdkVersion shifted from {old_target} to {new_target}.",
            "details": {"old": old_target, "new": new_target},
        })

    report = {
        "status": "breaking" if breaking else "compatible",
        "old_format": old_manifest["format"],
        "new_format": new_manifest["format"],
        "old_package": old_manifest.get("package"),
        "new_package": new_manifest.get("package"),
        "sdk_versions": {
            "old": {"min_sdk_version": old_min, "target_sdk_version": old_target},
            "new": {"min_sdk_version": new_min, "target_sdk_version": new_target},
            "min_sdk_increased": min_sdk_increased,
            "target_sdk_shifted": target_sdk_shifted,
        },
        "added_permissions": added_permissions,
        "removed_permissions": removed_permissions,
        "added_exported_components": added_exported,
        "removed_exported_components": removed_exported,
    }
    return report, breaking, warnings


def _plan_method_key(binding: dict[str, Any]) -> tuple[str, str]:
    return (binding["class_java_name"], binding["method"]["name"])


def _render_binding_type_decl(binding: dict[str, Any], cb_map: dict[str, dict[str, Any]]) -> str:
    m = binding["method"]
    if binding["registered_callbacks"]:
        cb_params: list[str] = []
        used_p: set[str] = set()
        for idx, p in enumerate(m["params"]):
            if p["java_type"] in cb_map:
                pname = _unique_name("callback", used_p)
                cb_params.append(f"{pname}: {cb_map[p['java_type']]['cb_type_name']}")
            else:
                pname = _unique_name(_to_camel(p["name"] or f"arg{idx}"), used_p)
                cb_params.append(f"{pname}: {_public_uts_type(p['descriptor'])}")
        sig = ", ".join(cb_params)
    else:
        parts: list[str] = []
        used_p = set()
        for idx, p in enumerate(m["params"]):
            pname = _unique_name(_to_camel(p["name"] or f"arg{idx}"), used_p)
            parts.append(f"{pname}: {_public_uts_type(p['descriptor'])}")
        sig = ", ".join(parts)
    return f"export type {binding['fn_type_name']} = ({sig}) => {_public_uts_type(m['return_descriptor'])}"


def _render_binding_impl(binding: dict[str, Any], *, has_callbacks: bool) -> str:
    m = binding["method"]
    lines: list[str] = []
    if binding["registered_callbacks"]:
        cb_map = {cb["java_name"]: cb for cb in binding["registered_callbacks"]}
        param_parts: list[str] = []
        call_args: list[str] = []
        used_p: set[str] = set()
        used_listeners: set[str] = set()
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
        lines.append(f"export function {binding['fn_name']}({', '.join(param_parts)}): {ret_ts} {{")
        lines.append("  const subscriptionId = ++activeSubscriptionId")
        for cb_obj, listener_var, cb_pname in listener_specs:
            lines.extend(
                _render_listener_anon_class(
                    cb_obj,
                    indent="  ",
                    listener_var=listener_var,
                    callback_var=cb_pname,
                )
            )
        target = (
            binding["class_simple_name"]
            if m["is_static"]
            else (binding["instance_var"] if binding["has_no_arg_ctor"] else f"({binding['instance_var']}!)")
        )
        call = f"{target}.{m['name']}({', '.join(call_args)})"
        lines.append(f"  {call}" if ret_ts == "void" else f"  return {call}")
        lines.append("}")
        return "\n".join(lines)

    param_parts = []
    call_args = []
    used_p = set()
    for idx, p in enumerate(m["params"]):
        pname = _unique_name(_to_camel(p["name"] or f"arg{idx}"), used_p)
        param_parts.append(f"{pname}: {_public_uts_type(p['descriptor'])}")
        call_args.append(pname)
    ret_ts = _public_uts_type(m["return_descriptor"])
    lines.append(
        f"export const {binding['fn_name']}: {binding['fn_type_name']} = "
        f"({', '.join(param_parts)}): {ret_ts} => {{"
    )
    if binding["is_stop_like"] and has_callbacks:
        lines.append("  // Advance subscriptionId first so any in-flight native callbacks become stale.")
        lines.append("  activeSubscriptionId += 1")
    target = (
        binding["class_simple_name"]
        if m["is_static"]
        else (binding["instance_var"] if binding["has_no_arg_ctor"] else f"({binding['instance_var']}!)")
    )
    call = f"{target}.{m['name']}({', '.join(call_args)})"
    lines.append(f"  {call}" if ret_ts == "void" else f"  return {call}")
    lines.append("}")
    return "\n".join(lines)


def _render_unbound_cb_impl(cb: dict[str, Any]) -> str:
    method_names = [m["name"] for m in cb["methods"]] or ["callback"]
    return "\n".join([
        f"// Skeleton for detected callback interface {cb['java_name']} ({', '.join(method_names)}).",
        "// Wire `listener` into your SDK registration call and keep @UTSJS.keepAlive + subscriptionId guard.",
        "@UTSJS.keepAlive",
        f"export function {cb['skeleton_fn_name']}(callback: {cb['cb_type_name']}): boolean {{",
        "  const subscriptionId = ++activeSubscriptionId",
        *_render_listener_anon_class(cb, indent="  "),
        "  // TODO: Register `listener` with your SDK and return registration status.",
        "  return listener != null",
        "}",
    ])


def _find_export_type_blocks(lines: list[str]) -> list[tuple[str, int, int]]:
    """Return [(type_name, start_idx, end_idx_exclusive), ...] for export type declarations."""
    blocks: list[tuple[str, int, int]] = []
    idx = 0
    while idx < len(lines):
        m = _EXPORT_TYPE_HEAD_RE.match(lines[idx].strip())
        if not m:
            idx += 1
            continue
        name = m.group(1)
        start = idx
        rhs = m.group(2)
        if "{" in rhs and "}" not in rhs:
            depth = rhs.count("{") - rhs.count("}")
            end = idx + 1
            while end < len(lines) and depth > 0:
                depth += lines[end].count("{") - lines[end].count("}")
                end += 1
            blocks.append((name, start, end))
            idx = end
        else:
            blocks.append((name, start, idx + 1))
            idx += 1
    return blocks


def _find_export_binding_blocks(lines: list[str]) -> dict[str, tuple[int, int]]:
    """Locate export function / export const blocks in index.uts by symbol name."""
    blocks: dict[str, tuple[int, int]] = {}
    idx = 0
    while idx < len(lines):
        stripped = lines[idx].strip()
        fn_m = _EXPORT_FN_HEAD_RE.match(stripped)
        const_m = _EXPORT_CONST_HEAD_RE.match(stripped) if fn_m is None else None
        if fn_m is None and const_m is None:
            idx += 1
            continue
        name = fn_m.group(1) if fn_m else const_m.group(1)  # type: ignore[union-attr]
        start = idx
        if start > 0 and lines[start - 1].strip() == "@UTSJS.keepAlive":
            start -= 1
        depth = 0
        opened = False
        end = idx
        while end < len(lines):
            depth += lines[end].count("{") - lines[end].count("}")
            if "{" in lines[end]:
                opened = True
            end += 1
            if opened and depth <= 0:
                break
        blocks[name] = (start, end)
        idx = end
    return blocks


def _strip_generated_banner_comments(text: str) -> str:
    kept = [
        line
        for line in text.splitlines()
        if not line.startswith("// Auto-generated uni-app ")
        and not line.startswith("// Source SHA-256: ")
        and not line.startswith("// Package: ")
        and not line.startswith("// 16 KB ELF status: ")
        and not line.startswith("// Detected permissions: ")
    ]
    return "\n".join(kept).strip()


def _unified_diff(rel_path: str, old_text: str, new_text: str) -> str:
    old_lines = old_text.splitlines(keepends=True)
    new_lines = new_text.splitlines(keepends=True)
    if old_lines and not old_lines[-1].endswith("\n"):
        old_lines[-1] += "\n"
    if new_lines and not new_lines[-1].endswith("\n"):
        new_lines[-1] += "\n"
    return "".join(
        difflib.unified_diff(
            old_lines,
            new_lines,
            fromfile=f"a/{rel_path}",
            tofile=f"b/{rel_path}",
        )
    )


def _patch_plugin_interface_uts(
    existing_text: str,
    old_plan: dict[str, Any],
    new_plan: dict[str, Any],
    new_filename: str,
) -> tuple[str, list[str]]:
    new_cb_map = {cb["java_name"]: cb for cb in new_plan["cb_entries"]}
    old_cb_map = {cb["java_name"]: cb for cb in old_plan["cb_entries"]}

    old_decls: dict[str, str] = {}
    for cb in old_plan["cb_entries"]:
        old_decls[cb["cb_type_name"]] = cb["type_decl"]
    for b in old_plan["method_bindings"]:
        old_decls[b["fn_type_name"]] = _render_binding_type_decl(b, old_cb_map)
    for cb in old_plan["unbound_callbacks"]:
        old_decls[cb["skeleton_type_name"]] = (
            f"export type {cb['skeleton_type_name']} = (callback: {cb['cb_type_name']}) => boolean"
        )
    if old_plan["reset_type_name"]:
        old_decls[old_plan["reset_type_name"]] = f"export type {old_plan['reset_type_name']} = () => void"

    new_decls: dict[str, str] = {}
    for cb in new_plan["cb_entries"]:
        new_decls[cb["cb_type_name"]] = cb["type_decl"]
    for b in new_plan["method_bindings"]:
        new_decls[b["fn_type_name"]] = _render_binding_type_decl(b, new_cb_map)
    for cb in new_plan["unbound_callbacks"]:
        new_decls[cb["skeleton_type_name"]] = (
            f"export type {cb['skeleton_type_name']} = (callback: {cb['cb_type_name']}) => boolean"
        )
    if new_plan["reset_type_name"]:
        new_decls[new_plan["reset_type_name"]] = f"export type {new_plan['reset_type_name']} = () => void"

    old_lines = existing_text.splitlines()
    blocks = _find_export_type_blocks(old_lines)
    notes: list[str] = []
    out_lines: list[str] = []
    cursor = 0
    present_names: set[str] = set()

    for name, start, end in blocks:
        out_lines.extend(old_lines[cursor:start])
        present_names.add(name)
        existing_block = "\n".join(old_lines[start:end])
        if name in new_decls:
            old_baseline = old_decls.get(name)
            new_decl = new_decls[name]
            if old_baseline != new_decl or existing_block.strip() == (old_baseline or "").strip():
                if existing_block.strip() != new_decl.strip():
                    out_lines.extend(new_decl.splitlines())
                    notes.append(f"Updated type `{name}` in `utssdk/interface.uts`.")
                else:
                    out_lines.extend(old_lines[start:end])
            else:
                out_lines.extend(old_lines[start:end])
        elif name in old_decls:
            out_lines.append(f"// [aar2uts upgrade] Removed in {new_filename}: {name}")
            notes.append(f"Marked removed type `{name}` in `utssdk/interface.uts`.")
        else:
            out_lines.extend(old_lines[start:end])
        cursor = end

    out_lines.extend(old_lines[cursor:])

    appended: list[str] = []
    for name, decl in new_decls.items():
        if name not in present_names:
            appended.append(decl)
            notes.append(f"Added type `{name}` to `utssdk/interface.uts`.")

    if appended:
        if out_lines and out_lines[-1].strip():
            out_lines.append("")
        out_lines.extend(appended)

    if out_lines and out_lines[-1] != "":
        out_lines.append("")
    return "\n".join(out_lines), notes


def _patch_plugin_index_uts(
    existing_text: str,
    old_plan: dict[str, Any],
    new_plan: dict[str, Any],
    new_filename: str,
) -> tuple[str, list[str]]:
    old_bindings = {b["fn_name"]: b for b in old_plan["method_bindings"]}
    new_bindings = {b["fn_name"]: b for b in new_plan["method_bindings"]}
    old_unbound = {cb["skeleton_fn_name"]: cb for cb in old_plan["unbound_callbacks"]}
    new_unbound = {cb["skeleton_fn_name"]: cb for cb in new_plan["unbound_callbacks"]}

    old_lines = existing_text.splitlines()
    blocks = _find_export_binding_blocks(old_lines)
    notes: list[str] = []
    skip_ranges: list[tuple[int, int, list[str]]] = []
    present_fns: set[str] = set()

    for fn_name, (start, end) in sorted(blocks.items(), key=lambda kv: kv[1][0]):
        present_fns.add(fn_name)
        if fn_name in new_bindings:
            new_b = new_bindings[fn_name]
            old_b = old_bindings.get(fn_name)
            new_impl = _render_binding_impl(new_b, has_callbacks=new_plan["has_callbacks"])
            old_impl = (
                _render_binding_impl(old_b, has_callbacks=old_plan["has_callbacks"])
                if old_b is not None
                else None
            )
            if old_impl != new_impl:
                skip_ranges.append((start, end, new_impl.splitlines()))
                notes.append(
                    f"Updated `{fn_name}` in `utssdk/app-android/index.uts` "
                    "(preserving @UTSJS.keepAlive and activeSubscriptionId guard)."
                )
        elif fn_name in new_unbound:
            new_cb = new_unbound[fn_name]
            old_cb = old_unbound.get(fn_name)
            new_impl = _render_unbound_cb_impl(new_cb)
            old_impl = _render_unbound_cb_impl(old_cb) if old_cb is not None else None
            if old_impl != new_impl:
                skip_ranges.append((start, end, new_impl.splitlines()))
                notes.append(f"Updated callback skeleton `{fn_name}` in `utssdk/app-android/index.uts`.")
        elif fn_name in old_bindings or fn_name in old_unbound:
            skip_ranges.append((
                start,
                end,
                [f"// [aar2uts upgrade] Removed in {new_filename}: {fn_name}"],
            ))
            notes.append(f"Flagged removed binding `{fn_name}` in `utssdk/app-android/index.uts`.")

    out_lines: list[str] = []
    cursor = 0
    for start, end, replacement in skip_ranges:
        out_lines.extend(old_lines[cursor:start])
        out_lines.extend(replacement)
        cursor = end
    out_lines.extend(old_lines[cursor:])

    joined_out = "\n".join(out_lines)
    # Add missing Java imports, interface.uts imports, and activeSubscriptionId guard.
    import_additions: list[str] = []
    for java_name, simple in sorted(new_plan["imports_needed"].items()):
        imp_line = f"import {simple} from '{java_name}'"
        if imp_line not in joined_out:
            import_additions.append(imp_line)

    needed_iface_types: list[str] = []
    for cb in new_plan["cb_entries"]:
        needed_iface_types.append(cb["cb_type_name"])
    for b in new_plan["method_bindings"]:
        needed_iface_types.append(b["fn_type_name"])
    for cb in new_plan["unbound_callbacks"]:
        needed_iface_types.append(cb["skeleton_type_name"])
    if new_plan["reset_type_name"] and new_plan["has_callbacks"]:
        needed_iface_types.append(new_plan["reset_type_name"])

    iface_import_re = re.compile(r"^import\s*\{([^}]*)\}\s*from\s*['\"]\.\./interface\.uts['\"]\s*$")
    iface_line_idx = None
    existing_iface_syms: list[str] = []
    for idx, line in enumerate(out_lines):
        m = iface_import_re.match(line.strip())
        if m:
            iface_line_idx = idx
            existing_iface_syms = [s.strip() for s in m.group(1).split(",") if s.strip()]
            break

    missing_iface_syms = [s for s in needed_iface_types if s not in existing_iface_syms]
    if iface_line_idx is not None and missing_iface_syms:
        merged_syms = existing_iface_syms + missing_iface_syms
        out_lines[iface_line_idx] = f"import {{ {', '.join(merged_syms)} }} from '../interface.uts'"
    elif iface_line_idx is None and needed_iface_types:
        import_additions.append(f"import {{ {', '.join(needed_iface_types)} }} from '../interface.uts'")

    guard_additions: list[str] = []
    if new_plan["has_callbacks"] and "activeSubscriptionId" not in joined_out:
        guard_additions = [
            "let activeSubscriptionId: number = 0",
            "",
        ]
        notes.append("Added `activeSubscriptionId` staleness guard to `utssdk/app-android/index.uts`.")

    if import_additions:
        insert_at = 0
        for idx, line in enumerate(out_lines):
            if line.startswith("import "):
                insert_at = idx + 1
        out_lines = out_lines[:insert_at] + import_additions + out_lines[insert_at:]

    if guard_additions:
        insert_at = 0
        for idx, line in enumerate(out_lines):
            if line.startswith("import "):
                insert_at = idx + 1
        if insert_at < len(out_lines) and out_lines[insert_at].strip() == "":
            insert_at += 1
        out_lines = out_lines[:insert_at] + guard_additions + out_lines[insert_at:]

    appended: list[str] = []
    for b in new_plan["method_bindings"]:
        if b["fn_name"] not in present_fns:
            appended.append(_render_binding_impl(b, has_callbacks=new_plan["has_callbacks"]))
            notes.append(f"Added `{b['fn_name']}` to `utssdk/app-android/index.uts`.")
    for cb in new_plan["unbound_callbacks"]:
        if cb["skeleton_fn_name"] not in present_fns:
            appended.append(_render_unbound_cb_impl(cb))
            notes.append(f"Added @UTSJS.keepAlive skeleton `{cb['skeleton_fn_name']}` to `utssdk/app-android/index.uts`.")
    if new_plan["reset_fn_name"] and new_plan["reset_fn_name"] not in present_fns and new_plan["has_callbacks"]:
        appended.append(
            f"export const {new_plan['reset_fn_name']}: {new_plan['reset_type_name']} = (): void => {{\n"
            "  activeSubscriptionId += 1\n"
            "}"
        )

    if appended:
        if out_lines and out_lines[-1].strip():
            out_lines.append("")
        out_lines.append("\n\n".join(appended))

    if out_lines and out_lines[-1] != "":
        out_lines.append("")
    return "\n".join(out_lines), notes


def _build_uts_migration_preview(
    old_scan: dict[str, Any],
    new_scan: dict[str, Any],
    plugin_info: dict[str, Any],
) -> tuple[dict[str, Any], str, str]:
    old_inspect = old_scan["inspect_report"]
    new_inspect = new_scan["inspect_report"]
    old_plan = _build_uts_plan(old_inspect)
    new_plan = _build_uts_plan(new_inspect)

    old_cbs = {cb["java_name"]: cb for cb in old_plan["cb_entries"]}
    new_cbs = {cb["java_name"]: cb for cb in new_plan["cb_entries"]}
    added_callbacks = sorted(set(new_cbs) - set(old_cbs))
    removed_callbacks = sorted(set(old_cbs) - set(new_cbs))
    changed_callbacks = sorted(
        jname
        for jname in (set(old_cbs) & set(new_cbs))
        if old_cbs[jname]["type_decl"] != new_cbs[jname]["type_decl"]
    )

    old_cb_map = old_cbs
    new_cb_map = new_cbs
    old_methods = {_plan_method_key(b): _render_binding_type_decl(b, old_cb_map) for b in old_plan["method_bindings"]}
    new_methods = {_plan_method_key(b): _render_binding_type_decl(b, new_cb_map) for b in new_plan["method_bindings"]}

    added_methods = [f"{cls}.{m}" for cls, m in sorted(set(new_methods) - set(old_methods))]
    removed_methods = [f"{cls}.{m}" for cls, m in sorted(set(old_methods) - set(new_methods))]
    changed_methods = [
        f"{cls}.{m}"
        for cls, m in sorted(set(old_methods) & set(new_methods))
        if old_methods[(cls, m)] != new_methods[(cls, m)]
    ]

    patch_chunks: list[str] = []
    changed_files: list[str] = []
    migration_notes: list[str] = []

    if plugin_info["provided"]:
        mode = "plugin_dir"
        proposed_iface, iface_notes = _patch_plugin_interface_uts(
            plugin_info["interface_uts"],
            old_plan,
            new_plan,
            new_scan["filename"],
        )
        migration_notes.extend(iface_notes)
        iface_diff = _unified_diff("utssdk/interface.uts", plugin_info["interface_uts"], proposed_iface)
        if iface_diff:
            patch_chunks.append(iface_diff)
            changed_files.append("utssdk/interface.uts")

        new_index_candidate = _render_index_uts(new_inspect, new_plan)
        if plugin_info["index_uts_present"]:
            proposed_index, idx_notes = _patch_plugin_index_uts(
                plugin_info["index_uts"],
                old_plan,
                new_plan,
                new_scan["filename"],
            )
            migration_notes.extend(idx_notes)
            index_diff = _unified_diff("utssdk/app-android/index.uts", plugin_info["index_uts"], proposed_index)
        else:
            index_diff = _unified_diff("utssdk/app-android/index.uts", "", new_index_candidate)
            migration_notes.append("Added candidate `utssdk/app-android/index.uts` with @UTSJS.keepAlive + activeSubscriptionId guard.")
        if index_diff:
            patch_chunks.append(index_diff)
            changed_files.append("utssdk/app-android/index.uts")

        if plugin_info["config_json_present"]:
            new_min = new_scan["manifest"].get("min_sdk_version")
            if isinstance(new_min, int) and new_min > 0:
                try:
                    cfg_obj = json.loads(plugin_info["config_json"])
                except ValueError:
                    cfg_obj = None
                if isinstance(cfg_obj, dict) and cfg_obj.get("minSdkVersion") != new_min:
                    updated_cfg = dict(cfg_obj)
                    updated_cfg["minSdkVersion"] = new_min
                    new_cfg_text = json.dumps(updated_cfg, indent=2, ensure_ascii=False) + "\n"
                    cfg_diff = _unified_diff("utssdk/app-android/config.json", plugin_info["config_json"], new_cfg_text)
                    if cfg_diff:
                        patch_chunks.append(cfg_diff)
                        changed_files.append("utssdk/app-android/config.json")
                        migration_notes.append(f"Updated `minSdkVersion` in `utssdk/app-android/config.json` to {new_min}.")
    else:
        mode = "baseline_diff"
        old_iface = _render_interface_uts(old_inspect, old_plan)
        new_iface = _render_interface_uts(new_inspect, new_plan)
        old_index = _render_index_uts(old_inspect, old_plan)
        new_index = _render_index_uts(new_inspect, new_plan)
        old_cfg = _render_config_json(old_inspect)
        new_cfg = _render_config_json(new_inspect)

        if _strip_generated_banner_comments(old_iface) != _strip_generated_banner_comments(new_iface):
            iface_diff = _unified_diff("utssdk/interface.uts", old_iface, new_iface)
            if iface_diff:
                patch_chunks.append(iface_diff)
                changed_files.append("utssdk/interface.uts")
        if _strip_generated_banner_comments(old_index) != _strip_generated_banner_comments(new_index):
            index_diff = _unified_diff("utssdk/app-android/index.uts", old_index, new_index)
            if index_diff:
                patch_chunks.append(index_diff)
                changed_files.append("utssdk/app-android/index.uts")
        if old_cfg != new_cfg:
            cfg_diff = _unified_diff("utssdk/app-android/config.json", old_cfg, new_cfg)
            if cfg_diff:
                patch_chunks.append(cfg_diff)
                changed_files.append("utssdk/app-android/config.json")

    if patch_chunks:
        patch_text = "\n".join(chunk.rstrip("\n") for chunk in patch_chunks) + "\n"
    else:
        patch_text = (
            f"# Read-only UTS migration preview ({old_scan['filename']} -> {new_scan['filename']})\n"
            "# No utssdk/interface.uts, utssdk/app-android/index.uts, or config.json changes detected.\n"
            "# Preserve @UTSJS.keepAlive and activeSubscriptionId staleness guards if callbacks exist.\n"
        )

    notes_lines: list[str] = [
        "# UTS Migration Preview Notes",
        "",
        f"- **Comparison**: `{old_scan['filename']}` -> `{new_scan['filename']}`",
        f"- **Preview mode**: `{mode}` (`read_only=true`; no user project files were modified)",
        "- **Review rule**: Inspect `uts-migration.patch` manually before applying to any `uni_modules` UTS plugin.",
        "",
        "## Callback & Bridge Guard Audit",
        "",
        f"- **Added callbacks**: {len(added_callbacks)}",
        f"- **Changed callbacks**: {len(changed_callbacks)}",
        f"- **Removed callbacks**: {len(removed_callbacks)}",
        f"- **Added public methods**: {len(added_methods)}",
        f"- **Changed public methods**: {len(changed_methods)}",
        f"- **Removed public methods**: {len(removed_methods)}",
        "",
        "All callback-registering bindings and unbound callback skeletons retain `@UTSJS.keepAlive` and `activeSubscriptionId` staleness checks so delayed native callbacks after `stop` / `onHide` / `onUnload` are ignored.",
        "",
    ]
    if migration_notes:
        notes_lines.extend(["## Proposed Patch Actions", ""])
        for item in migration_notes:
            notes_lines.append(f"- {item}")
        notes_lines.append("")

    for heading, items in (
        ("Changed Callbacks", changed_callbacks),
        ("Added Callbacks", added_callbacks),
        ("Removed Callbacks", removed_callbacks),
        ("Changed Methods", changed_methods),
        ("Added Methods", added_methods),
        ("Removed Methods", removed_methods),
    ):
        if items:
            notes_lines.extend([f"### {heading}", ""])
            for val in items:
                notes_lines.append(f"- `{val}`")
            notes_lines.append("")

    notes_lines.extend([
        "## Next Verification Steps",
        "",
        "1. Review `uts-migration.patch` hunks and update any `any` object types to concrete UTS types.",
        "2. Verify AndroidManifest permissions, exported components, and `minSdkVersion` in `utssdk/app-android/config.json`.",
        "3. Build a custom Android debug base in HBuilderX and verify callback lifecycle on a physical device.",
        "",
    ])

    summary = {
        "mode": mode,
        "read_only": True,
        "patch_file": "uts-migration.patch",
        "notes_file": "uts-migration-notes.md",
        "has_changes": bool(patch_chunks),
        "changed_files": changed_files,
        "added_callbacks": added_callbacks,
        "changed_callbacks": changed_callbacks,
        "removed_callbacks": removed_callbacks,
        "added_methods": added_methods,
        "changed_methods": changed_methods,
        "removed_methods": removed_methods,
        "preserves_keep_alive": True,
        "preserves_subscription_guard": True,
    }
    return summary, patch_text, "\n".join(notes_lines)


def validate_chaos_scenario_v1(raw: dict[str, Any]) -> None:
    """Validate synthesized draft strictly against droid-chaos Scenario v1 schema."""
    allowed_top = {
        "schema_version",
        "scenario_id",
        "package_name",
        "activity",
        "description",
        "recovery_budget_ms",
        "restore_airplane_mode",
        "steps",
    }
    required_top = {"schema_version", "scenario_id", "package_name", "steps"}
    if not isinstance(raw, dict):
        raise ValueError("Scenario must be a JSON object.")
    if not required_top.issubset(raw.keys()) or set(raw.keys()) - allowed_top:
        raise ValueError("Invalid top-level scenario keys.")
    if type(raw["schema_version"]) is not int or raw["schema_version"] != 1:
        raise ValueError("schema_version must be 1.")
    if not isinstance(raw["scenario_id"], str) or not _CHAOS_ID_RE.fullmatch(raw["scenario_id"]):
        raise ValueError("Invalid scenario_id.")
    if not isinstance(raw["package_name"], str) or not _CHAOS_PKG_RE.fullmatch(raw["package_name"]):
        raise ValueError("Invalid package_name.")
    if "activity" in raw and (not isinstance(raw["activity"], str) or not _CHAOS_ACT_RE.fullmatch(raw["activity"])):
        raise ValueError("Invalid activity.")
    if "description" in raw and (not isinstance(raw["description"], str) or not raw["description"].strip() or len(raw["description"]) > 512):
        raise ValueError("Invalid description.")
    if "recovery_budget_ms" in raw and (type(raw["recovery_budget_ms"]) is not int or not (1 <= raw["recovery_budget_ms"] <= 600_000)):
        raise ValueError("Invalid recovery_budget_ms.")
    if "restore_airplane_mode" in raw and type(raw["restore_airplane_mode"]) is not bool:
        raise ValueError("Invalid restore_airplane_mode.")

    steps = raw["steps"]
    if not isinstance(steps, list) or not (1 <= len(steps) <= 64):
        raise ValueError("steps must contain 1..64 items.")

    action_specs: dict[str, tuple[set[str], set[str]]] = {
        "launch_activity": (
            set(),
            {"activity", "wait_for_launch", "force_stop_first", "max_launch_ms", "capture_logcat", "clear_logcat_before"},
        ),
        "airgap_enable": (set(), {"settle_ms"}),
        "assert_airgap": (set(), {"expected", "require_validated_network"}),
        "trim_memory": (set(), {"level", "capture_logcat"}),
        "process_kill": (set(), {"method", "capture_logcat"}),
        "logcat_wait": (
            {"pattern"},
            {"match_mode", "poll_interval_ms", "max_recovery_ms", "fail_on_crash", "fail_on_anr", "fail_on_lmk", "tag_filter"},
        ),
    }
    common = {"step_id", "action", "description", "timeout_ms"}
    seen_ids: set[str] = set()
    for step in steps:
        if not isinstance(step, dict) or "action" not in step:
            raise ValueError("Step missing action.")
        action = step["action"]
        if action not in action_specs:
            raise ValueError(f"Unsupported step action: {action!r}")
        req, opt = action_specs[action]
        if not req.issubset(step.keys()) or (set(step.keys()) - req - opt - common):
            raise ValueError(f"Invalid keys for step action {action!r}.")
        if "step_id" in step:
            sid = step["step_id"]
            if not isinstance(sid, str) or not _CHAOS_ID_RE.fullmatch(sid) or sid in seen_ids:
                raise ValueError(f"Invalid or duplicate step_id: {sid!r}")
            seen_ids.add(sid)
        if "description" in step and (not isinstance(step["description"], str) or len(step["description"]) > 512):
            raise ValueError("Step description exceeds 512 chars.")
        if "timeout_ms" in step and (type(step["timeout_ms"]) is not int or not (100 <= step["timeout_ms"] <= 300_000)):
            raise ValueError("Invalid step timeout_ms.")


def _build_chaos_regression_draft(
    old_scan: dict[str, Any],
    new_scan: dict[str, Any],
    manifest_diff: dict[str, Any],
    uts_summary: dict[str, Any],
    page_report: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    triggers: list[str] = []
    if manifest_diff.get("added_permissions"):
        triggers.append("added_permissions")
    if manifest_diff.get("added_exported_components"):
        triggers.append("added_exported_components")
    if manifest_diff.get("sdk_versions", {}).get("target_sdk_shifted"):
        triggers.append("target_sdk_shifted")
    if manifest_diff.get("sdk_versions", {}).get("min_sdk_increased"):
        triggers.append("min_sdk_increased")
    if new_scan["inspect_report"]["callback_interfaces"] or uts_summary["changed_callbacks"] or uts_summary["added_callbacks"]:
        triggers.append("uts_callbacks")
    if page_report.get("regressions") or page_report.get("new_unaligned_libraries"):
        triggers.append("native_16kb_changes")
    if not triggers:
        triggers.append("baseline_upgrade_smoke")

    slug = derive_plugin_id(new_scan["filename"], new_scan["manifest"].get("package"))
    scenario_id = f"aar2uts-upgrade-{slug}"[:128]
    if not _CHAOS_ID_RE.fullmatch(scenario_id):
        scenario_id = "aar2uts-upgrade-regression"

    has_perm_or_comp_delta = bool(
        manifest_diff.get("added_permissions")
        or manifest_diff.get("added_exported_components")
        or manifest_diff.get("sdk_versions", {}).get("target_sdk_shifted")
    )
    has_callbacks = bool(new_scan["inspect_report"]["callback_interfaces"])

    airgap_note = (
        "Enable airplane mode to verify SDK network/permission fallback behavior after manifest changes."
        if has_perm_or_comp_delta
        else "Enable airplane mode to verify offline SDK resilience during upgrade regression."
    )
    trim_note = (
        "Dispatch RUNNING_CRITICAL trim_memory to stress @UTSJS.keepAlive callback retention and native buffers."
        if has_callbacks
        else "Dispatch RUNNING_CRITICAL trim_memory to stress upgraded SDK memory handling."
    )
    kill_note = (
        "Force-stop target app process to verify activeSubscriptionId staleness guard and component cleanup."
        if has_callbacks or manifest_diff.get("added_exported_components")
        else "Force-stop target app process and verify clean teardown without crash or ANR."
    )

    desc = (
        "TEMPLATE PLACEHOLDER (<REPLACE_WITH_APP_PACKAGE> / <REPLACE_WITH_LAUNCHER_ACTIVITY>): "
        f"Replace package_name and activity before droid-chaos execution. SDK upgrade {old_scan['filename']} -> "
        f"{new_scan['filename']} ({', '.join(triggers)})."
    )[:512]

    steps: list[dict[str, Any]] = [
        {
            "step_id": "launch-target-app",
            "action": "launch_activity",
            "description": "TEMPLATE PLACEHOLDER (<REPLACE_WITH_APP_PACKAGE> / <REPLACE_WITH_LAUNCHER_ACTIVITY>): Launch host app before fault injection.",
            "activity": ".REPLACE_WITH_LAUNCHER_ACTIVITY",
            "wait_for_launch": True,
            "force_stop_first": False,
            "max_launch_ms": 5000,
            "capture_logcat": True,
            "timeout_ms": 30000,
        },
        {
            "step_id": "enable-airgap",
            "action": "airgap_enable",
            "description": airgap_note[:512],
            "settle_ms": 100,
            "timeout_ms": 15000,
        },
        {
            "step_id": "verify-airgap",
            "action": "assert_airgap",
            "description": "Confirm airplane_mode_on=1 and zero active connected transports.",
            "expected": "enabled",
            "require_validated_network": False,
            "timeout_ms": 15000,
        },
        {
            "step_id": "trim-memory",
            "action": "trim_memory",
            "description": trim_note[:512],
            "level": "RUNNING_CRITICAL",
            "capture_logcat": True,
            "timeout_ms": 15000,
        },
        {
            "step_id": "kill-process",
            "action": "process_kill",
            "description": kill_note[:512],
            "method": "am_force_stop",
            "capture_logcat": True,
            "timeout_ms": 15000,
        },
        {
            "step_id": "relaunch-target-app",
            "action": "launch_activity",
            "description": "TEMPLATE PLACEHOLDER (<REPLACE_WITH_APP_PACKAGE> / <REPLACE_WITH_LAUNCHER_ACTIVITY>): Relaunch host app after force-stop with fresh logcat.",
            "activity": ".REPLACE_WITH_LAUNCHER_ACTIVITY",
            "wait_for_launch": True,
            "force_stop_first": False,
            "max_launch_ms": 5000,
            "clear_logcat_before": True,
            "capture_logcat": True,
            "timeout_ms": 30000,
        },
        {
            "step_id": "wait-recovery",
            "action": "logcat_wait",
            "description": "TEMPLATE PLACEHOLDER (<REPLACE_WITH_APP_PACKAGE> / <REPLACE_WITH_LAUNCHER_ACTIVITY>): Replace pattern with app-specific recovery marker.",
            "pattern": "Displayed <REPLACE_WITH_APP_PACKAGE>/<REPLACE_WITH_LAUNCHER_ACTIVITY>",
            "match_mode": "substring",
            "poll_interval_ms": 250,
            "max_recovery_ms": 5000,
            "fail_on_crash": True,
            "fail_on_anr": True,
            "fail_on_lmk": True,
            "timeout_ms": 30000,
        },
    ]

    scenario: dict[str, Any] = {
        "schema_version": 1,
        "scenario_id": scenario_id,
        "package_name": "replace.with.app.package",
        "activity": ".REPLACE_WITH_LAUNCHER_ACTIVITY",
        "description": desc,
        "recovery_budget_ms": 15000 if has_perm_or_comp_delta else 10000,
        "restore_airplane_mode": True,
        "steps": steps,
    }
    validate_chaos_scenario_v1(scenario)

    meta = {
        "file": "chaos-regression.json",
        "schema_version": 1,
        "scenario_id": scenario_id,
        "requires_target_app_placeholders": True,
        "placeholders": ["<REPLACE_WITH_APP_PACKAGE>", "<REPLACE_WITH_LAUNCHER_ACTIVITY>"],
        "step_count": len(steps),
        "actions": [s["action"] for s in steps],
        "triggers": triggers,
    }
    return scenario, meta


def _md_cell(value: Any) -> str:
    return str(value).replace("\r", " ").replace("\n", " ").replace("|", "\\|").replace("`", "'")


def _render_upgrade_markdown(report: dict[str, Any]) -> str:
    status = report["status"]
    exit_code = report["exit_code"]
    old_in = report["inputs"]["old"]
    new_in = report["inputs"]["new"]
    dims = report["dimensions"]
    summary = report["summary"]

    verdict = "BREAKING" if status == "breaking" else "COMPATIBLE"
    lines: list[str] = [
        "# aar2uts Upgrade Audit Report",
        "",
        f"**Verdict:** `{verdict}` (`status={status}`, `exit_code={exit_code}`)",
        "",
        "## Archives",
        "",
        "| Role | Filename | Type | Size (bytes) | SHA-256 |",
        "| --- | --- | --- | ---: | --- |",
        f"| Old | `{_md_cell(old_in['filename'])}` | `{old_in['archive_type']}` | {old_in['size_bytes']} | `{old_in['sha256'][:16]}...` |",
        f"| New | `{_md_cell(new_in['filename'])}` | `{new_in['archive_type']}` | {new_in['size_bytes']} | `{new_in['sha256'][:16]}...` |",
        "",
        "## 4-Dimension Compatibility Summary",
        "",
        "| Dimension | Status | Summary |",
        "| --- | --- | --- |",
    ]

    page = dims["page_size_16kb"]
    jni = dims["native_jni"]
    jvm = dims["jvm_api"]
    man = dims["manifest"]

    page_hl = (
        page.get("note")
        if page["status"] == "no_64bit_native_libs"
        else (
            f"ELF64 {page['elf64_count']['old']}->{page['elf64_count']['new']}, "
            f"regressions={len(page['regressions'])}, new_unaligned={len(page['new_unaligned_libraries'])}, "
            f"invalid={len(page['invalid_libraries'])}"
        )
    )
    jni_hl = (
        jni.get("note")
        if jni["status"] == "not_applicable"
        else (
            f"ABIs {','.join(jni['old_abis']) or 'none'}->{','.join(jni['new_abis']) or 'none'}, "
            f"-abi={len(jni['removed_abis'])}, -lib={len(jni['removed_libraries'])}, "
            f"-jni={len(jni['removed_jni_symbols'])}, +jni={len(jni['added_jni_symbols'])}"
        )
    )
    jvm_hl = (
        jvm.get("note")
        if jvm["status"] == "not_applicable"
        else (
            f"classes {jvm['old_public_class_count']}->{jvm['new_public_class_count']}, "
            f"-cls={len(jvm['removed_classes'])}, -meth={len(jvm['removed_methods'])}, "
            f"sig_chg={len(jvm['signature_changed_methods'])}, -fld={len(jvm['removed_fields']) + len(jvm['changed_fields'])}"
        )
    )
    man_hl = (
        man.get("note")
        if man["status"] == "not_applicable"
        else (
            f"minSdk {man['sdk_versions']['old']['min_sdk_version']}->{man['sdk_versions']['new']['min_sdk_version']}, "
            f"targetSdk {man['sdk_versions']['old']['target_sdk_version']}->{man['sdk_versions']['new']['target_sdk_version']}, "
            f"+perm={len(man['added_permissions'])}, +exported={len(man['added_exported_components'])}"
        )
    )

    for dim_key, hl in (
        ("page_size_16kb", page_hl),
        ("native_jni", jni_hl),
        ("jvm_api", jvm_hl),
        ("manifest", man_hl),
    ):
        lines.append(f"| `{dim_key}` | `{summary['dimensions'][dim_key]}` | {_md_cell(hl)} |")

    lines.extend(["", "## Breaking Changes", ""])
    if not report["breaking_changes"]:
        lines.append("No breaking binary compatibility changes, 16 KB regressions, or disallowed manifest additions detected.")
    else:
        lines.extend(["| Dimension | Code | Subject | Message |", "| --- | --- | --- | --- |"])
        for item in report["breaking_changes"]:
            lines.append(
                f"| `{item['dimension']}` | `{item['code']}` | `{_md_cell(item['subject'])}` | {_md_cell(item['message'])} |"
            )

    if report["warnings"]:
        lines.extend(["", "## Warnings & Policy Notes", ""])
        for item in report["warnings"]:
            lines.append(
                f"- **[{item['dimension']}] `{item['code']}`** `{_md_cell(item['subject'])}`: {_md_cell(item['message'])}"
            )

    uts = report["uts_migration"]
    chaos = report["chaos_regression"]
    lines.extend([
        "",
        "## Read-Only UTS Migration Preview",
        "",
        f"- **Mode**: `{uts['mode']}` (strictly read-only; no project files modified)",
        f"- **Files**: `{uts['patch_file']}`, `{uts['notes_file']}`",
        f"- **Changes detected**: `{uts['has_changes']}` ({', '.join(uts['changed_files']) or 'none'})",
        "- **Lifecycle Guards**: `@UTSJS.keepAlive` and `activeSubscriptionId` staleness guard preserved.",
        "",
        "## Chaos Regression Draft",
        "",
        f"- **File**: `{chaos['file']}` (`schema_version={chaos['schema_version']}`, `scenario_id={chaos['scenario_id']}`)",
        f"- **Triggers**: {', '.join(chaos['triggers'])}",
        f"- **Required Template Placeholders**: {', '.join(f'`{p}`' for p in chaos['placeholders'])}",
        "",
        "## Provenance & Scope Limits",
        "",
    ])
    for note in report["provenance"]["notes"]:
        lines.append(f"- {_md_cell(note)}")
    lines.append("")
    return "\n".join(lines)


def _esc(value: Any) -> str:
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=True)
    return html.escape(text, quote=True)


def _render_upgrade_html(report: dict[str, Any], patch_text: str) -> str:
    """Render zero-script, CSP-hardened static HTML report."""
    is_breaking = report["status"] == "breaking"
    badge_cls = "status-fail" if is_breaking else "status-pass"
    badge_txt = "BREAKING" if is_breaking else "COMPATIBLE"
    old_in = report["inputs"]["old"]
    new_in = report["inputs"]["new"]
    summary = report["summary"]
    dims = report["dimensions"]
    uts = report["uts_migration"]
    chaos = report["chaos_regression"]

    dim_rows: list[str] = []
    for dim_key, label in (
        ("page_size_16kb", "ELF64 16 KB Page Alignment"),
        ("native_jni", "JNI Native Symbols & ABIs"),
        ("jvm_api", "JVM Public/Protected API"),
        ("manifest", "AndroidManifest Delta"),
    ):
        st = summary["dimensions"][dim_key]
        pill_cls = "pill-fail" if st == "breaking" else ("pill-warn" if st in ("no_64bit_native_libs", "not_applicable") else "pill-ok")
        detail = dims[dim_key].get("note") or f"status={st}"
        dim_rows.append(
            f"<tr><td><strong>{_esc(label)}</strong><div class='small'><code>{_esc(dim_key)}</code></div></td>"
            f"<td><span class='pill {pill_cls}'>{_esc(st)}</span></td>"
            f"<td>{_esc(detail)}</td></tr>"
        )

    breaking_rows = "".join(
        "<tr>"
        f"<td><code>{_esc(b['dimension'])}</code></td>"
        f"<td><code>{_esc(b['code'])}</code></td>"
        f"<td><code>{_esc(b['subject'])}</code></td>"
        f"<td>{_esc(b['message'])}</td>"
        "</tr>"
        for b in report["breaking_changes"]
    )
    breaking_section = (
        f"<div class='table-wrap'><table><thead><tr><th>Dimension</th><th>Code</th><th>Subject</th><th>Message</th></tr></thead>"
        f"<tbody>{breaking_rows}</tbody></table></div>"
        if breaking_rows
        else "<p class='muted'>No breaking compatibility changes detected.</p>"
    )

    warnings_html = (
        "<ul>"
        + "".join(
            f"<li><code>[{_esc(w['dimension'])}] {_esc(w['code'])}</code> "
            f"<code>{_esc(w['subject'])}</code>: {_esc(w['message'])}</li>"
            for w in report["warnings"]
        )
        + "</ul>"
        if report["warnings"]
        else "<p class='muted'>No warnings.</p>"
    )

    patch_preview = "\n".join(patch_text.splitlines()[:80])
    notes_html = "".join(f"<li>{_esc(n)}</li>" for n in report["provenance"]["notes"])

    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<meta http-equiv='Content-Security-Policy' content=\"{HTML_CSP}\">"
        f"<title>aar2uts upgrade · {_esc(old_in['filename'])} -&gt; {_esc(new_in['filename'])}</title><style>"
        "*{box-sizing:border-box}"
        "body{margin:0;background:#f3f6fa;color:#142130;font:14px/1.6 system-ui,-apple-system,sans-serif}"
        "main{max-width:1280px;margin:28px auto;padding:28px;background:#fff;border:1px solid #d5dfe9;border-radius:14px}"
        "header{display:flex;justify-content:space-between;align-items:baseline;flex-wrap:wrap;gap:12px;border-bottom:2px solid #e2e8f0;padding-bottom:14px}"
        "h1{margin:0;font-size:26px}h2{margin:24px 0 10px;font-size:18px}"
        ".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin:18px 0}"
        ".card{background:#f8fafc;border:1px solid #dce5ef;border-radius:10px;padding:12px 14px}"
        ".label{font-size:11px;text-transform:uppercase;color:#526477;font-weight:700}"
        ".value{font-size:17px;font-weight:700;margin-top:4px}.small{font-size:12px;color:#526477;overflow-wrap:anywhere}"
        ".muted{color:#64748b}"
        ".status-badge{display:inline-block;padding:2px 10px;border-radius:999px;font-size:13px;font-weight:700}"
        ".status-pass{background:#dcfce7;color:#166534}.status-fail{background:#fee2e2;color:#991b1b}"
        ".pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700}"
        ".pill-ok{background:#dcfce7;color:#166534}.pill-fail{background:#fee2e2;color:#991b1b}.pill-warn{background:#fef3c7;color:#92400e}"
        ".table-wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:13px}"
        "th,td{border:1px solid #dce3eb;padding:9px 10px;text-align:left;vertical-align:top;overflow-wrap:anywhere}"
        "th{background:#eef3f8}tbody tr:nth-child(even){background:#f8fafc}"
        "pre{background:#0f172a;color:#e2e8f0;padding:14px;border-radius:8px;overflow-x:auto;font-size:12px;line-height:1.45}"
        "code{font-family:ui-monospace,Consolas,monospace;font-size:92%}"
        ".banner{margin:16px 0;padding:14px 18px;border-radius:10px;border-left:5px solid #1d5bbf;background:#eff6ff;color:#1e3a8a}"
        "</style></head><body><main>"
        f"<header><h1>aar2uts upgrade</h1><div class='small'>Static Audit v1 · aar2uts {_esc(report['tool_version'])}</div></header>"
        "<section class='banner'><strong>Static Binary &amp; Read-Only Preview Only</strong>: "
        "<code>uts-migration.patch</code> was not applied to any user project, and <code>chaos-regression.json</code> "
        "requires target app placeholders before device testing.</section>"
        "<section class='grid'>"
        f"<div class='card'><div class='label'>Verdict</div><div class='value'><span class='status-badge {badge_cls}'>{badge_txt}</span></div><div class='small'>exit_code={_esc(str(report['exit_code']))}</div></div>"
        f"<div class='card'><div class='label'>Old Archive</div><div class='value'><code>{_esc(old_in['filename'])}</code></div><div class='small'>{_esc(old_in['sha256'][:16])}...</div></div>"
        f"<div class='card'><div class='label'>New Archive</div><div class='value'><code>{_esc(new_in['filename'])}</code></div><div class='small'>{_esc(new_in['sha256'][:16])}...</div></div>"
        f"<div class='card'><div class='label'>Findings</div><div class='value'>{_esc(str(summary['breaking_count']))} breaking / {_esc(str(summary['warning_count']))} warn</div><div class='small'>additive={_esc(str(summary['additive_count']))}</div></div>"
        f"<div class='card'><div class='label'>UTS Patch Preview</div><div class='value'><code>{_esc(uts['mode'])}</code></div><div class='small'>read_only=true · files={_esc(str(len(uts['changed_files'])))}</div></div>"
        f"<div class='card'><div class='label'>Chaos Draft</div><div class='value'><code>{_esc(chaos['scenario_id'])}</code></div><div class='small'>steps={_esc(str(chaos['step_count']))}</div></div>"
        "</section>"
        "<h2>4-Dimension Audit</h2>"
        f"<div class='table-wrap'><table><thead><tr><th>Dimension</th><th>Status</th><th>Notes</th></tr></thead><tbody>{''.join(dim_rows)}</tbody></table></div>"
        "<h2>Breaking Changes</h2>"
        f"{breaking_section}"
        "<h2>Warnings &amp; Policy Notes</h2>"
        f"{warnings_html}"
        "<h2>Read-Only UTS Migration Patch Preview (<code>uts-migration.patch</code>)</h2>"
        f"<pre>{_esc(patch_preview)}</pre>"
        "<h2>Provenance &amp; Scope Limits</h2>"
        f"<ul>{notes_html}</ul>"
        "</main></body></html>\n"
    )



def _pageguard_advisory(old_scan: dict[str, Any], new_scan: dict[str, Any]) -> dict[str, Any]:
    libraries: dict[str, list[dict[str, Any]]] = {}
    actions = []
    for side, scan in (("old", old_scan), ("new", new_scan)):
        entries = []
        for key in sorted(scan["elf_details"]):
            lib = scan["elf_details"][key]
            category = ("needs_evidence" if lib["status"] == "invalid_elf" else
                        "supplier_upgrade" if lib["elf_class"] == 64 and lib["status"] == "fail" else "none")
            entry = {"entry": lib["entry"], "abi": lib["abi"], "sha256": lib.get("sha256"),
                     "archive_sha256": scan["sha256"], "elf": lib["status"],
                     "source_kind": "unknown", "remediation": category}
            entries.append(entry)
            if side == "new" and category == "supplier_upgrade":
                actions.append({"entry": lib["entry"], "sha256": lib.get("sha256"),
                                "archive_sha256": scan["sha256"], "action": "request_16kb_rebuilt_aar",
                                "issue_created": False})
        libraries[side] = entries
    return {"schema_version": 1, "libraries": libraries, "supplier_actions": actions,
            "guidance": "NDK r28+ defaults to 16KB ELF alignment. For r27 and lower, rebuild source with "
                        "-Wl,-z,max-page-size=16384 and -Wl,-z,common-page-size=16384. "
                        "Flags cannot repair a precompiled .so. Request a rebuilt SDK or a supported version; "
                        "an archive filename or UTS plugin directory alone does not establish Maven/UTS origin.",
            "final_apk_verified": False, "relro_verified": False, "device_verified": False,
            "note": "Additive static advice only; upgrade exit_code still describes old/new regressions. "
                    "A preexisting unaligned library can keep upgrade exit 0 and still require supplier action. "
                    "Recheck final APK ZIP packaging, AAB-to-APK delivery, RELRO and 16KB device runtime separately."}


def _compute_upgrade_bundle(
    old_archive: str | Path,
    new_archive: str | Path,
    *,
    plugin_dir: str | Path | None = None,
    allow_permission_additions: bool = False,
    use_javap: bool = False,
) -> tuple[dict[str, Any], dict[str, str]]:
    plugin_info = _read_plugin_dir_readonly(plugin_dir)
    old_scan = scan_archive_for_upgrade(old_archive, use_javap=use_javap)
    new_scan = scan_archive_for_upgrade(new_archive, use_javap=use_javap)

    page_report, jni_report, elf_breaking, elf_warnings = _diff_native_and_page_size(
        old_scan["elf_details"], new_scan["elf_details"]
    )
    jvm_report, jvm_breaking, jvm_warnings = _diff_jvm_surface(
        old_scan["jvm_surface"], new_scan["jvm_surface"]
    )
    manifest_report, manifest_breaking, manifest_warnings = _diff_manifest_surface(
        old_scan["manifest"],
        new_scan["manifest"],
        allow_permission_additions=allow_permission_additions,
    )

    breaking_changes = sorted(
        [*elf_breaking, *jvm_breaking, *manifest_breaking],
        key=lambda item: (item["dimension"], item["code"], item["subject"]),
    )
    warnings = sorted(
        [*elf_warnings, *jvm_warnings, *manifest_warnings],
        key=lambda item: (item["dimension"], item["code"], item["subject"]),
    )

    status = "breaking" if breaking_changes else "compatible"
    exit_code = 1 if breaking_changes else 0

    additive_count = (
        len(jvm_report["added_classes"])
        + len(jvm_report["added_methods"])
        + len(jvm_report["added_fields"])
        + len(jni_report["added_abis"])
        + len(jni_report["added_libraries"])
        + len(jni_report["added_jni_symbols"])
        + len(page_report["improved_libraries"])
    )

    uts_summary, patch_text, notes_text = _build_uts_migration_preview(old_scan, new_scan, plugin_info)
    chaos_scenario, chaos_meta = _build_chaos_regression_draft(
        old_scan, new_scan, manifest_report, uts_summary, page_report
    )

    report: dict[str, Any] = {
        "schema_version": 1,
        "tool": "aar2uts",
        "tool_version": __version__,
        "command": "upgrade",
        "status": status,
        "exit_code": exit_code,
        "inputs": {
            "old": {
                "filename": old_scan["filename"],
                "archive_type": old_scan["archive_type"],
                "size_bytes": old_scan["size_bytes"],
                "sha256": old_scan["sha256"],
            },
            "new": {
                "filename": new_scan["filename"],
                "archive_type": new_scan["archive_type"],
                "size_bytes": new_scan["size_bytes"],
                "sha256": new_scan["sha256"],
            },
            "plugin_dir": {
                "provided": plugin_info["provided"],
                "name": plugin_info["name"],
                "interface_uts_present": plugin_info["interface_uts_present"],
                "index_uts_present": plugin_info["index_uts_present"],
                "config_json_present": plugin_info["config_json_present"],
            },
        },
        "options": {
            "allow_permission_additions": allow_permission_additions,
        },
        "summary": {
            "breaking_count": len(breaking_changes),
            "warning_count": len(warnings),
            "additive_count": additive_count,
            "dimensions": {
                "page_size_16kb": page_report["status"],
                "native_jni": jni_report["status"],
                "jvm_api": jvm_report["status"],
                "manifest": manifest_report["status"],
            },
        },
        "breaking_changes": breaking_changes,
        "warnings": warnings,
        "dimensions": {
            "page_size_16kb": page_report,
            "native_jni": jni_report,
            "jvm_api": jvm_report,
            "manifest": manifest_report,
        },
        "pageguard": _pageguard_advisory(old_scan, new_scan),
        "uts_migration": uts_summary,
        "chaos_regression": chaos_meta,
        "artifacts": {
            "report_json": "report.json",
            "report_md": "report.md",
            "report_html": "report.html",
            "uts_migration_patch": "uts-migration.patch",
            "uts_migration_notes": "uts-migration-notes.md",
            "chaos_regression_json": "chaos-regression.json",
        },
        "provenance": {
            "analysis": "static_bytecode_elf_manifest_diff",
            "device_verified": False,
            "notes": [
                "Static binary diff only: compatible status does not verify Gradle packaging, R8/ProGuard keep rules, dynamic JNI RegisterNatives bindings, or real-device callbacks.",
                "uts-migration.patch is a read-only review preview and was not applied to any existing UTS plugin.",
                "chaos-regression.json is a droid-chaos Scenario v1 template draft requiring target app values (<REPLACE_WITH_APP_PACKAGE>, <REPLACE_WITH_LAUNCHER_ACTIVITY>).",
            ],
        },
    }

    report_json_text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    report_md_text = _render_upgrade_markdown(report)
    report_html_text = _render_upgrade_html(report, patch_text)
    chaos_json_text = json.dumps(chaos_scenario, indent=2, ensure_ascii=True, allow_nan=False) + "\n"

    files = {
        "report.json": report_json_text,
        "report.md": report_md_text,
        "report.html": report_html_text,
        "uts-migration.patch": patch_text,
        "uts-migration-notes.md": notes_text,
        "chaos-regression.json": chaos_json_text,
    }
    return report, files


def audit_archive_upgrade(
    old_archive: str | Path,
    new_archive: str | Path,
    *,
    allow_permission_additions: bool = False,
    use_javap: bool = False,
) -> dict[str, Any]:
    """Run strictly read-only 4-dimensional upgrade audit in memory (no files written)."""
    report, _ = _compute_upgrade_bundle(
        old_archive,
        new_archive,
        plugin_dir=None,
        allow_permission_additions=allow_permission_additions,
        use_javap=use_javap,
    )
    return report


def run_upgrade_to_dir(
    old_archive: str | Path,
    new_archive: str | Path,
    output_dir: str | Path,
    *,
    plugin_dir: str | Path | None = None,
    allow_permission_additions: bool = False,
    use_javap: bool = False,
) -> dict[str, Any]:
    """Audit archive upgrade and exclusively write all 6 upgrade artifacts to a new directory."""
    out_path = _validate_upgrade_out_dir(output_dir)
    report, files = _compute_upgrade_bundle(
        old_archive,
        new_archive,
        plugin_dir=plugin_dir,
        allow_permission_additions=allow_permission_additions,
        use_javap=use_javap,
    )

    try:
        out_path.mkdir(parents=False, exist_ok=False)
    except FileExistsError as exc:
        raise Aar2UtsError(
            E_OUTPUT_EXISTS,
            f"Refusing to overwrite existing output path: {out_path}",
            path=str(out_path),
        ) from exc
    except OSError as exc:
        raise Aar2UtsError(E_IO, f"Failed to create output directory {out_path}: {exc}", path=str(out_path)) from exc

    try:
        for filename, content in files.items():
            with (out_path / filename).open("x", encoding="utf-8", newline="\n") as fh:
                fh.write(content)
    except OSError as exc:
        raise Aar2UtsError(E_IO, f"Failed while writing upgrade artifacts to {out_path}: {exc}", path=str(out_path)) from exc

    return report

