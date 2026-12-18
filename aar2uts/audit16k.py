"""Read-only, absolute ELF64 audit of local and explicitly resolved plugin AARs."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import re
from typing import Any
from zipfile import BadZipFile, ZipFile
import zlib

from .elf_check import inspect_elf_for_upgrade
from .errors import Aar2UtsError, E_ARGUMENT, E_ARCHIVE, E_IO
from .manifest import parse_android_manifest
from .parser import _read_validated_archive_bytes, _validate_archive_entries
from .upgrade import _validate_upgrade_out_dir

_COORDINATE = re.compile(r"[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+")
_ANDROID_ABIS = {"arm64-v8a", "x86_64", "armeabi-v7a", "x86"}
_MAX_AARS = 256
_MAX_JSON_BYTES = 1024 * 1024
_MAX_JSON_DEPTH = 256


def _check_json_nesting(raw: bytes, path: Path) -> None:
    depth = 0
    in_string = False
    escaped = False
    for byte in raw:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:  # backslash
                escaped = True
            elif byte == 0x22:  # double quote
                in_string = False
            continue
        if byte == 0x22:
            in_string = True
        elif byte in (0x5B, 0x7B):  # [ or {
            depth += 1
            if depth > _MAX_JSON_DEPTH:
                raise ValueError(f"JSON input exceeds parser nesting limit: {path}")
        elif byte in (0x5D, 0x7D):  # ] or }
            if depth > 0:
                depth -= 1


def _read_json(path: Path) -> tuple[dict[str, Any], str]:
    if path.stat().st_size > _MAX_JSON_BYTES:
        raise ValueError(f"JSON input exceeds {_MAX_JSON_BYTES} bytes: {path}")
    raw = path.read_bytes()
    _check_json_nesting(raw, path)
    try:
        data = json.loads(raw)
    except RecursionError as exc:
        raise ValueError(f"JSON input exceeds parser nesting limit: {path}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Expected a JSON object: {path}")
    return data, hashlib.sha256(raw).hexdigest()


def _evidence_path(base: Path, value: Any) -> Path:
    if (not isinstance(value, str) or not value.strip() or "\x00" in value
            or ".." in re.split(r"[/\\]", value)):
        raise ValueError("Evidence paths must be nonempty and have no parent segments.")
    return (base / value).resolve()


def _manifest_inputs(path: Path) -> tuple[dict[str, Any], dict[Path, dict[str, Any]]]:
    data, digest = _read_json(path)
    if (set(data) != {"consumer_configuration", "artifacts"}
            or not isinstance(data["consumer_configuration"], str)
            or not data["consumer_configuration"].strip()
            or not isinstance(data["artifacts"], list) or len(data["artifacts"]) > _MAX_AARS):
        raise ValueError("Expected Toolkit consumer_configuration and artifacts (at most 256 records).")
    artifacts: dict[Path, dict[str, Any]] = {}
    for record in data["artifacts"]:
        if not isinstance(record, dict) or set(record) not in ({"coordinate", "path"}, {"uts_module", "path"}):
            raise ValueError("Each resolved artifact needs path and either coordinate or uts_module.")
        aar = _evidence_path(path.parent, record["path"])
        if aar.suffix.lower() != ".aar":
            raise ValueError(f"Resolved artifact is not an AAR: {aar}")
        origin: dict[str, Any] = {"status": "supplied_evidence", "source_kind": "unknown"}
        if "coordinate" in record:
            coordinate = record["coordinate"]
            if not isinstance(coordinate, str) or not _COORDINATE.fullmatch(coordinate):
                raise ValueError("Expected an exact resolved group:module:version coordinate.")
            origin.update(source_kind="maven", coordinate=coordinate)
        else:
            module = _evidence_path(path.parent, record["uts_module"])
            package, package_hash = _read_json(module / "package.json")
            if (not isinstance(package.get("id"), str) or not package["id"].strip()
                    or not aar.is_relative_to((module / "utssdk/app-android/libs").resolve())):
                raise ValueError("UTS evidence needs a module id and an AAR physically bundled under its libs directory.")
            origin.update(source_kind="uts", uts_module=package["id"], package_sha256=package_hash)
        if aar in artifacts and artifacts[aar] != origin:
            raise ValueError(f"Conflicting resolved origin declarations for {aar}")
        artifacts[aar] = origin
    return {"path": str(path), "sha256": digest,
            "consumer_configuration": data["consumer_configuration"]}, artifacts


def _scan_aar(path: Path, origin: dict[str, Any], bundle: dict[str, Any] | None) -> dict[str, Any]:
    _, path_str, kind, raw, digest = _read_validated_archive_bytes(path)
    if kind != "aar":
        raise Aar2UtsError(E_ARCHIVE, "Only AAR containers are supported by audit-16k.", path=path_str)
    libraries = []
    with ZipFile(io.BytesIO(raw)) as archive:
        entries = _validate_archive_entries(archive, path_str)
        if "AndroidManifest.xml" not in entries:
            raise Aar2UtsError(E_ARCHIVE, "Invalid AAR: missing required AndroidManifest.xml.", path=path_str)
        manifest = parse_android_manifest(archive.read("AndroidManifest.xml"))
        if manifest["format"] not in ("xml", "axml"):
            raise Aar2UtsError(E_ARCHIVE, "Unreadable or incomplete AndroidManifest.xml.", path=path_str)
        for entry in sorted(e for e in entries if e.lower().endswith(".so")):
            parts = entry.split("/")
            payload = archive.read(entry)
            abi = parts[1] if len(parts) == 3 and parts[0] in ("jni", "lib") else None
            elf = inspect_elf_for_upgrade(payload, entry_name=entry, expected_abi=abi)
            if (abi not in _ANDROID_ABIS or elf["status"] == "invalid_elf"
                    or elf["abi_match"] is not True or elf["pt_load_count"] == 0):
                status = "unable"
                reason = elf.get("error", "Unsupported native entry path/ABI or ELF machine does not match its ABI.")
            elif elf["elf_class"] == 32:
                status, reason = "not_applicable", "ELF32 is outside the ELF64 16 KB check."
            elif elf["status"] == "fail":
                status, reason = "fail", "ELF64 PT_LOAD alignment/congruence check failed."
            else:
                status, reason = "pass", "ELF64 PT_LOAD checks passed; other delivery/runtime checks remain unverified."
            libraries.append({"entry": entry, "abi": abi, "sha256": elf["sha256"],
                              "size_bytes": len(payload), "status": status, "reason": reason, "elf": elf,
                              "zip": "not_checked_final_apk"})
    return {"path": str(path), "sha256": digest, "size_bytes": len(raw),
            "origin": origin, "bundle": bundle, "libraries": libraries}


def render_audit_markdown(report: dict[str, Any]) -> str:
    lines = ["# Plugin ELF64 16 KB audit", "", f"Status: {report['status']} (exit {report['exit_code']})",
             f"Scope: {report['scope']}; coverage: {report['coverage']}; applicability: {report['applicability']}", ""]
    for archive in report["archives"]:
        lines.extend([f"AAR: {archive['path']}", f"AAR SHA-256: {archive['sha256']}",
                      f"Origin evidence: {json.dumps(archive['origin'], ensure_ascii=False)}", ""])
        for library in archive["libraries"]:
            lines.append(f"- {library['entry']}: {library['status']}; SHA-256 {library['sha256']}")
        lines.append("")
    for error in report["errors"]:
        lines.append(f"- Unable: {error['path']}: {error['message']}")
    lines.extend(["", "Only the specified AAR bytes were inspected. Dependency graph, final APK ZIP alignment,",
                  "RELRO, HBuilderX compilation, JNI loading, and 16 KB device/runtime behavior are not verified.",
                  "Declared coordinates and filenames are not verified vendor origin.",
                  "Request a rebuilt/supported AAR for failing precompiled ELF64 libraries; recheck final delivery.",
                  "No binaries, ABI filters, input files, or remote issues were changed.", ""])
    return "\n".join(lines)


def audit_plugin_16k(
    plugin_dir: str | Path, *, aar_manifest: str | Path | None = None,
    output_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Audit a specified AAR scope; incomplete inputs take exit 2 over known failures (exit 1)."""
    plugin = Path(plugin_dir).resolve()
    out = _validate_upgrade_out_dir(output_dir) if output_dir is not None else None
    if out is not None and out.resolve().is_relative_to(plugin):
        raise Aar2UtsError(E_ARGUMENT, "Audit output must be outside the read-only plugin directory.")
    report: dict[str, Any] = {
        "schema_version": 1, "tool": "aar2uts", "command": "audit-16k", "page_size": 16384,
        "plugin": {"path": str(plugin)}, "status": "unable", "exit_code": 2,
        "scope": "local_and_supplied_resolved_aars" if aar_manifest is not None else "local_bundled_aars",
        "coverage": "partial", "applicability": "unknown", "dependency_coverage": "partial",
        "evidence": {}, "declared_dependencies": [], "archives": [], "errors": [], "supplier_actions": [],
        "boundaries": {"local_scope": "utssdk/app-android/libs/*.aar (direct children)",
                       "dependency_graph_verified": False, "vendor_authorship_verified": False,
                       "final_apk_verified": False, "relro_verified": False, "device_verified": False,
                       "hbuilderx_compiled": False, "inputs_modified": False},
    }

    def error(path: Path, message: str) -> None:
        report["errors"].append({"path": str(path), "message": message})

    try:
        package, package_hash = _read_json(plugin / "package.json")
        if not isinstance(package.get("id"), str) or not package["id"].strip():
            raise ValueError("Plugin package.json needs a nonempty id.")
        report["plugin"].update(id=package["id"], package_sha256=package_hash)
        android = plugin / "utssdk/app-android"
        config, config_hash = _read_json(android / "config.json")
        dependencies = config.get("dependencies", [])
        if not isinstance(dependencies, list) or any(
                not isinstance(c, str) or not _COORDINATE.fullmatch(c) for c in dependencies):
            raise ValueError("Only a dependencies array of exact group:module:version strings is supported.")
        report["declared_dependencies"] = dependencies
        report["evidence"]["config_sha256"] = config_hash
        bundled = sorted(p for p in (android / "libs").glob("*") if p.suffix.lower() == ".aar")
        inputs: dict[Path, dict[str, Any]] = {p.resolve(): {"status": "unknown", "source_kind": "unknown"}
                                             for p in bundled}
        bundles = {}
        for path in bundled:
            if not path.resolve().is_relative_to((android / "libs").resolve()):
                raise ValueError(f"Bundled AAR resolves outside its libs directory: {path}")
            bundles[path.resolve()] = {"plugin_id": package["id"], "package_sha256": package_hash,
                                      "relative_path": path.relative_to(plugin).as_posix()}
        resolved = {}
        if aar_manifest is not None:
            manifest_path = Path(aar_manifest).resolve()
            try:
                report["evidence"]["aar_manifest"], resolved = _manifest_inputs(manifest_path)
                inputs.update(resolved)
            except (OSError, ValueError) as exc:
                error(manifest_path, str(exc))
        coordinates = {v.get("coordinate") for v in resolved.values()}
        for coordinate in dependencies:
            if coordinate not in coordinates:
                error(android / "config.json", f"Required dependency lacks explicit resolved AAR evidence: {coordinate}")
        if len(inputs) > _MAX_AARS:
            raise ValueError("Too many AAR inputs (maximum 256).")
        for path, origin in sorted(inputs.items()):
            try:
                archive = _scan_aar(path, origin, bundles.get(path))
                report["archives"].append(archive)
                for library in archive["libraries"]:
                    if library["status"] == "unable":
                        error(path, f"{library['entry']}: {library['reason']}")
                    if library["status"] == "fail":
                        report["supplier_actions"].append({
                            "aar": str(path), "aar_sha256": archive["sha256"], "entry": library["entry"],
                            "abi": library["abi"], "native_sha256": library["sha256"],
                            "action": "request_16kb_rebuilt_aar", "issue_created": False,
                        })
            except (Aar2UtsError, OSError, ValueError, BadZipFile, zlib.error, EOFError, RuntimeError) as exc:
                error(path, str(exc))
    except (Aar2UtsError, OSError, ValueError) as exc:
        error(plugin, str(exc))

    libraries = [lib for a in report["archives"] for lib in a["libraries"]]
    has_elf64 = any(lib["elf"]["elf_class"] == 64 for lib in libraries)
    if not report["errors"]:
        report["dependency_coverage"] = "supplied_inputs_checked"
        report["applicability"] = "applicable" if has_elf64 else "not_applicable"
        report["coverage"] = "complete" if has_elf64 else "no_native"
        if has_elf64:
            report["status"] = "fail" if report["supplier_actions"] else "pass"
            report["exit_code"] = 1 if report["status"] == "fail" else 0
    if out is not None:
        try:
            out.mkdir()
            (out / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            (out / "report.md").write_text(render_audit_markdown(report), encoding="utf-8")
        except OSError as exc:
            raise Aar2UtsError(E_IO, f"Could not write audit evidence: {exc}", path=str(out)) from exc
    return report
