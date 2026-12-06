"""Inspect Android .aar and .jar archives using Python 3.11+ standard library."""

from __future__ import annotations

import hashlib
import io
from pathlib import Path, PurePosixPath
from typing import Any
from zipfile import BadZipFile, ZipFile
import zlib

from .classfile import (
    ClassParseError,
    javap_available,
    jvm_type_to_uts,
    parse_class_api_surface,
    parse_class_bytes,
    run_javap_fallback,
)
from .elf_check import check_archive_native_libs, scan_archive_elf_details
from .errors import Aar2UtsError, E_ARCHIVE, E_ARGUMENT, E_IO, E_NOT_FOUND
from .manifest import parse_android_manifest, parse_manifest_for_upgrade

MAX_ARCHIVE_BYTES = 256 * 1024 * 1024
MAX_ENTRY_BYTES = 64 * 1024 * 1024
MAX_TOTAL_UNCOMPRESSED_BYTES = 512 * 1024 * 1024
MAX_CLASS_ENTRIES = 20000


def _validate_zip_entry_name(name: str) -> None:
    if not name:
        return
    if "\\" in name or name.startswith("/"):
        raise Aar2UtsError(E_ARCHIVE, f"Unsafe archive entry path: {name!r}")
    parts = PurePosixPath(name).parts
    if any(part in ("..", "") for part in parts) or ":" in parts[0]:
        raise Aar2UtsError(E_ARCHIVE, f"Unsafe archive entry path: {name!r}")


def _validate_archive_entries(archive: ZipFile, path_str: str) -> list[str]:
    total_uncompressed = 0
    files: list[str] = []
    seen: set[str] = set()
    for info in archive.infolist():
        _validate_zip_entry_name(info.filename)
        if info.filename in seen:
            raise Aar2UtsError(E_ARCHIVE, f"Duplicate ZIP entry: {info.filename!r}", path=path_str)
        seen.add(info.filename)
        if info.is_dir():
            continue
        if info.file_size > MAX_ENTRY_BYTES:
            raise Aar2UtsError(
                E_ARCHIVE,
                f"Archive entry {info.filename!r} exceeds {MAX_ENTRY_BYTES} byte limit.",
                path=path_str,
            )
        total_uncompressed += info.file_size
        if total_uncompressed > MAX_TOTAL_UNCOMPRESSED_BYTES:
            raise Aar2UtsError(
                E_ARCHIVE,
                f"Archive uncompressed size exceeds {MAX_TOTAL_UNCOMPRESSED_BYTES} byte limit.",
                path=path_str,
            )
        files.append(info.filename)

    try:
        corrupt = archive.testzip()
    except (BadZipFile, zlib.error, RuntimeError, EOFError) as exc:
        raise Aar2UtsError(E_ARCHIVE, f"Corrupt ZIP archive: {exc}", path=path_str) from exc
    if corrupt is not None:
        raise Aar2UtsError(E_ARCHIVE, f"Corrupt ZIP entry CRC: {corrupt}", path=path_str)
    return files


def _is_android_generated_class(java_name: str) -> bool:
    simple = java_name.rsplit(".", 1)[-1]
    return simple == "R" or simple.startswith("R$") or simple == "BuildConfig"


def _is_anonymous_or_local_class(java_name: str) -> bool:
    simple = java_name.rsplit(".", 1)[-1]
    if "$" not in simple:
        return False
    tail = simple.split("$", 1)[1]
    return bool(tail and tail[0].isdigit())


def _collect_class_buffers_from_zip(
    zf: ZipFile,
    source_prefix: str,
    entries: list[str],
) -> list[tuple[str, bytes]]:
    collected: list[tuple[str, bytes]] = []
    for entry in sorted(entries):
        if not entry.endswith(".class"):
            continue
        if entry.startswith("META-INF/") or entry == "module-info.class":
            continue
        collected.append((f"{source_prefix}{entry}", zf.read(entry)))
    return collected


def _extract_class_buffers(
    archive: ZipFile,
    entries: list[str],
    archive_type: str,
    path_str: str,
) -> tuple[list[tuple[str, bytes]], list[str]]:
    class_buffers: list[tuple[str, bytes]] = []
    jar_entries_scanned: list[str] = []

    if archive_type == "aar":
        nested_jars = [
            e
            for e in sorted(entries)
            if e == "classes.jar" or (e.startswith("libs/") and e.lower().endswith(".jar"))
        ]
        for jar_entry in nested_jars:
            jar_entries_scanned.append(jar_entry)
            jar_bytes = archive.read(jar_entry)
            try:
                with ZipFile(io.BytesIO(jar_bytes)) as nested_zip:
                    nested_files = _validate_archive_entries(nested_zip, f"{path_str}!{jar_entry}")
                    class_buffers.extend(
                        _collect_class_buffers_from_zip(nested_zip, f"{jar_entry}:", nested_files)
                    )
            except BadZipFile as exc:
                raise Aar2UtsError(
                    E_ARCHIVE,
                    f"Corrupt nested JAR {jar_entry!r}: {exc}",
                    path=path_str,
                ) from exc
        direct_classes = [e for e in entries if e.endswith(".class")]
        if direct_classes:
            class_buffers.extend(_collect_class_buffers_from_zip(archive, "", direct_classes))
    else:
        jar_entries_scanned.append("<root>")
        class_buffers.extend(_collect_class_buffers_from_zip(archive, "", entries))

    if len(class_buffers) > MAX_CLASS_ENTRIES:
        raise Aar2UtsError(
            E_ARCHIVE,
            f"Archive contains {len(class_buffers)} class files (limit {MAX_CLASS_ENTRIES}).",
            path=path_str,
        )
    return class_buffers, jar_entries_scanned


def _parse_classes_from_buffers(
    class_buffers: list[tuple[str, bytes]],
    *,
    use_javap: bool,
) -> tuple[list[dict[str, Any]], list[str]]:
    warnings: list[str] = []
    parsed_classes: list[dict[str, Any]] = []
    can_javap = javap_available() if use_javap else False
    for source_entry, cls_bytes in class_buffers:
        parsed: dict[str, Any] | None = None
        try:
            parsed = parse_class_bytes(cls_bytes)
        except ClassParseError as exc:
            if javap_available():
                parsed = run_javap_fallback(cls_bytes)
            if parsed is None:
                warnings.append(f"Skipped unreadable class {source_entry}: {exc}")
                continue
        if use_javap and can_javap and parsed.get("parser_engine") == "python":
            javap_info = run_javap_fallback(cls_bytes)
            if javap_info is not None:
                parsed["javap_verified"] = True
        parsed["source_entry"] = source_entry
        parsed_classes.append(parsed)

    public_classes = [
        cls
        for cls in parsed_classes
        if cls["is_public"]
        and not cls["is_synthetic"]
        and not _is_anonymous_or_local_class(cls["java_name"])
    ]

    known_class_names = {
        cls["java_name"]
        for cls in public_classes
        if not _is_android_generated_class(cls["java_name"])
    }
    callback_names = {
        cls["java_name"]
        for cls in public_classes
        if cls["is_callback_candidate"] and not _is_android_generated_class(cls["java_name"])
    }

    for cls in public_classes:
        cls["is_android_generated"] = _is_android_generated_class(cls["java_name"])
        for ctor in cls["constructors"]:
            for param in ctor["params"]:
                param["uts_type"] = jvm_type_to_uts(param["descriptor"], known_classes=known_class_names)
        for method in cls["methods"]:
            method["return_uts_type"] = jvm_type_to_uts(
                method["return_descriptor"], known_classes=known_class_names
            )
            reg_cbs: list[str] = []
            for param in method["params"]:
                param["uts_type"] = jvm_type_to_uts(
                    param["descriptor"], known_classes=known_class_names
                )
                if param["java_type"] in callback_names and param["java_type"] not in reg_cbs:
                    reg_cbs.append(param["java_type"])
            method["registers_callbacks"] = reg_cbs

    public_classes.sort(key=lambda item: item["java_name"])
    return public_classes, warnings


def _read_validated_archive_bytes(archive_path: str | Path) -> tuple[Path, str, str, bytes, str]:
    path_str = str(archive_path)
    if "\x00" in path_str:
        raise Aar2UtsError(E_ARGUMENT, "Input archive path contains NUL byte.")
    path = Path(archive_path)
    if not path.exists():
        raise Aar2UtsError(E_NOT_FOUND, f"Input archive not found: {path_str}", path=path_str)
    if not path.is_file():
        raise Aar2UtsError(E_NOT_FOUND, f"Input path is not a regular file: {path_str}", path=path_str)

    suffix = path.suffix.lower()
    if suffix not in (".aar", ".jar"):
        raise Aar2UtsError(
            E_ARCHIVE,
            f"Unsupported archive extension {path.suffix!r}; expected .aar or .jar.",
            path=path_str,
        )
    archive_type = suffix[1:]

    try:
        file_size = path.stat().st_size
        if file_size > MAX_ARCHIVE_BYTES:
            raise Aar2UtsError(
                E_ARCHIVE,
                f"Input archive exceeds max size ({file_size} > {MAX_ARCHIVE_BYTES} bytes).",
                path=path_str,
            )
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise Aar2UtsError(E_IO, f"Could not read input archive: {exc}", path=path_str) from exc

    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    return path, path_str, archive_type, raw_bytes, sha256


def _build_inspect_report(
    path: Path,
    archive_type: str,
    raw_bytes: bytes,
    sha256: str,
    manifest: dict[str, Any],
    public_classes: list[dict[str, Any]],
    jar_entries_scanned: list[str],
    class_warnings: list[str],
    native_libs: dict[str, Any],
) -> dict[str, Any]:
    callback_interfaces = [
        {
            "java_name": cls["java_name"],
            "simple_name": cls["simple_name"],
            "kind": cls["kind"],
            "reasons": cls["callback_reasons"],
            "methods": cls["methods"],
        }
        for cls in public_classes
        if cls["is_callback_candidate"] and not cls["is_android_generated"]
    ]

    non_generated_classes = [cls for cls in public_classes if not cls["is_android_generated"]]
    warnings = list(manifest.get("warnings", [])) + class_warnings
    if archive_type == "aar" and not jar_entries_scanned:
        warnings.append("No classes.jar or libs/*.jar entries found in AAR.")

    top_status = "fail" if native_libs["status"] == "fail" else "pass"

    return {
        "schema_version": 1,
        "tool": "aar2uts",
        "command": "inspect",
        "status": top_status,
        "input": {
            "path": str(path.resolve()),
            "filename": path.name,
            "archive_type": archive_type,
            "size_bytes": len(raw_bytes),
            "sha256": sha256,
        },
        "manifest": manifest,
        "classes": non_generated_classes,
        "callback_interfaces": callback_interfaces,
        "native_libs": native_libs,
        "summary": {
            "public_class_count": len(non_generated_classes),
            "callback_interface_count": len(callback_interfaces),
            "permission_count": len(manifest["permissions"]),
            "service_count": len(manifest["services"]),
            "receiver_count": len(manifest["receivers"]),
            "jar_entries_scanned": jar_entries_scanned,
        },
        "warnings": warnings,
        "provenance": {
            "analysis": "static_bytecode_and_elf",
            "device_verified": False,
            "notes": [
                "Static inspection reads AndroidManifest.xml, JVM .class bytecode, and ELF PT_LOAD headers only.",
                "Passing static inspection does not verify Gradle packaging, R8/ProGuard rules, JNI runtime loading, or device callbacks.",
            ],
        },
    }


def read_and_inspect_archive(
    archive_path: str | Path,
    *,
    use_javap: bool = False,
) -> tuple[dict[str, Any], bytes]:
    """Validate and inspect an .aar or .jar file, returning (report, raw_bytes)."""
    path, path_str, archive_type, raw_bytes, sha256 = _read_validated_archive_bytes(archive_path)

    try:
        with ZipFile(io.BytesIO(raw_bytes)) as archive:
            entries = _validate_archive_entries(archive, path_str)
            entry_set = set(entries)

            if archive_type == "aar" and "AndroidManifest.xml" not in entry_set:
                raise Aar2UtsError(
                    E_ARCHIVE,
                    "Invalid AAR: missing required AndroidManifest.xml entry.",
                    path=path_str,
                )

            manifest_bytes = archive.read("AndroidManifest.xml") if "AndroidManifest.xml" in entry_set else None
            manifest = parse_android_manifest(manifest_bytes)
            class_buffers, jar_entries_scanned = _extract_class_buffers(
                archive, entries, archive_type, path_str
            )
            public_classes, class_warnings = _parse_classes_from_buffers(
                class_buffers, use_javap=use_javap
            )
            native_libs = check_archive_native_libs(archive, entries)
    except BadZipFile as exc:
        raise Aar2UtsError(E_ARCHIVE, f"Invalid or corrupt ZIP archive: {exc}", path=path_str) from exc
    except Aar2UtsError:
        raise
    except (OSError, ValueError, zlib.error, EOFError) as exc:
        raise Aar2UtsError(E_ARCHIVE, f"Failed to inspect archive: {exc}", path=path_str) from exc

    report = _build_inspect_report(
        path,
        archive_type,
        raw_bytes,
        sha256,
        manifest,
        public_classes,
        jar_entries_scanned,
        class_warnings,
        native_libs,
    )
    return report, raw_bytes


def scan_archive_for_upgrade(
    archive_path: str | Path,
    *,
    use_javap: bool = False,
) -> dict[str, Any]:
    """Read archive once and extract full upgrade-audit surfaces plus inspect report."""
    path, path_str, archive_type, raw_bytes, sha256 = _read_validated_archive_bytes(archive_path)

    try:
        with ZipFile(io.BytesIO(raw_bytes)) as archive:
            entries = _validate_archive_entries(archive, path_str)
            entry_set = set(entries)

            if archive_type == "aar" and "AndroidManifest.xml" not in entry_set:
                raise Aar2UtsError(
                    E_ARCHIVE,
                    "Invalid AAR: missing required AndroidManifest.xml entry.",
                    path=path_str,
                )

            manifest_bytes = archive.read("AndroidManifest.xml") if "AndroidManifest.xml" in entry_set else None
            manifest_ext = parse_manifest_for_upgrade(manifest_bytes)
            manifest_inspect = {
                k: v for k, v in manifest_ext.items() if k not in ("all_components", "exported_components")
            }

            class_buffers, jar_entries_scanned = _extract_class_buffers(
                archive, entries, archive_type, path_str
            )
            public_classes, class_warnings = _parse_classes_from_buffers(
                class_buffers, use_javap=use_javap
            )

            surface_classes: dict[str, dict[str, Any]] = {}
            surface_warnings: list[str] = []
            for source_entry, cls_bytes in class_buffers:
                try:
                    surf = parse_class_api_surface(cls_bytes)
                except ClassParseError as exc:
                    surface_warnings.append(f"Skipped unreadable class {source_entry}: {exc}")
                    continue
                jname = surf["java_name"]
                if (
                    surf["is_synthetic"]
                    or surf["is_module"]
                    or jname.endswith(".package-info")
                    or _is_anonymous_or_local_class(jname)
                    or _is_android_generated_class(jname)
                ):
                    continue
                surface_classes[jname] = surf

            native_libs = check_archive_native_libs(archive, entries)
            elf_details = scan_archive_elf_details(archive, entries)
            dex_files = sorted(
                e for e in entries if e.startswith("classes") and e.endswith(".dex")
            )
    except BadZipFile as exc:
        raise Aar2UtsError(E_ARCHIVE, f"Invalid or corrupt ZIP archive: {exc}", path=path_str) from exc
    except Aar2UtsError:
        raise
    except (OSError, ValueError, zlib.error, EOFError) as exc:
        raise Aar2UtsError(E_ARCHIVE, f"Failed to inspect archive: {exc}", path=path_str) from exc

    inspect_report = _build_inspect_report(
        path,
        archive_type,
        raw_bytes,
        sha256,
        manifest_inspect,
        public_classes,
        jar_entries_scanned,
        class_warnings,
        native_libs,
    )
    return {
        "filename": path.name,
        "archive_type": archive_type,
        "size_bytes": len(raw_bytes),
        "sha256": sha256,
        "inspect_report": inspect_report,
        "manifest": manifest_ext,
        "jvm_surface": {
            "classes": surface_classes,
            "sources": jar_entries_scanned if class_buffers or archive_type == "jar" and any(e.endswith(".class") for e in entries) else ([e for e in jar_entries_scanned if e != "<root>"]),
            "dex_files": dex_files,
            "warnings": surface_warnings,
        },
        "elf_details": elf_details,
    }


def inspect_archive(archive_path: str | Path, *, use_javap: bool = False) -> dict[str, Any]:
    """Inspect an .aar or .jar file and return the structured JSON report."""
    report, _ = read_and_inspect_archive(archive_path, use_javap=use_javap)
    return report
