"""Pure-Python ELF32/ELF64 PT_LOAD alignment checker for Android 16 KB page support."""

from __future__ import annotations

import struct
from typing import Any
from zipfile import ZipFile

PAGE_16K = 16384
PT_LOAD = 1
MAX_ELF_BYTES = 128 * 1024 * 1024  # 128 MiB bounded read per native library

ELF_ABIS: dict[tuple[int, int], str] = {
    (1, 40): "armeabi-v7a",
    (2, 183): "arm64-v8a",
    (1, 3): "x86",
    (2, 62): "x86_64",
    (2, 243): "riscv64",
}


def check_elf_bytes(
    data: bytes,
    *,
    entry_name: str = "<memory>",
    expected_abi: str | None = None,
) -> dict[str, Any]:
    """Inspect ELF32 or ELF64 bytes for PT_LOAD p_align >= 16384."""
    base: dict[str, Any] = {
        "entry": entry_name,
        "expected_abi": expected_abi,
        "detected_abi": None,
        "abi_match": None,
        "elf_class": None,
        "endianness": None,
        "e_machine": None,
        "pt_load_count": 0,
        "min_p_align": None,
        "min_p_align_hex": None,
        "aligned_16k": False,
        "applies_to_android_16k_policy": False,
        "status": "invalid_elf",
        "pt_load_segments": [],
    }

    if len(data) < 20 or data[:4] != b"\x7fELF":
        base["error"] = "Missing ELF magic header."
        return base

    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2):
        base["error"] = f"Unsupported EI_CLASS={ei_class}."
        return base
    if ei_data not in (1, 2):
        base["error"] = f"Unsupported EI_DATA={ei_data}."
        return base

    endian = "<" if ei_data == 1 else ">"
    elf_bits = 32 if ei_class == 1 else 64
    base["elf_class"] = elf_bits
    base["endianness"] = "little" if ei_data == 1 else "big"
    base["applies_to_android_16k_policy"] = elf_bits == 64

    min_ehdr = 52 if elf_bits == 32 else 64
    if len(data) < min_ehdr:
        base["error"] = f"Truncated ELF{elf_bits} header ({len(data)} < {min_ehdr} bytes)."
        return base

    e_machine = struct.unpack_from(f"{endian}H", data, 18)[0]
    detected_abi = ELF_ABIS.get((ei_class, e_machine))
    base["e_machine"] = e_machine
    base["detected_abi"] = detected_abi
    if expected_abi and detected_abi:
        base["abi_match"] = detected_abi == expected_abi

    if elf_bits == 32:
        e_phoff = struct.unpack_from(f"{endian}I", data, 28)[0]
        e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", data, 42)
        min_phdr = 32
    else:
        e_phoff = struct.unpack_from(f"{endian}Q", data, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", data, 54)
        min_phdr = 56

    if e_phnum == 0 or e_phoff == 0:
        base["status"] = "fail"
        base["error"] = "ELF has zero program headers."
        return base
    if e_phentsize < min_phdr:
        base["error"] = f"Invalid e_phentsize={e_phentsize} (expected >= {min_phdr})."
        return base
    if e_phoff + (e_phnum * e_phentsize) > len(data):
        base["error"] = "ELF program header table exceeds file length."
        return base

    pt_load_segments: list[dict[str, Any]] = []
    for idx in range(e_phnum):
        off = e_phoff + idx * e_phentsize
        if elf_bits == 32:
            p_type, p_offset, p_vaddr, _p_paddr, _p_filesz, _p_memsz, _p_flags, p_align = (
                struct.unpack_from(f"{endian}IIIIIIII", data, off)
            )
        else:
            p_type, _p_flags, p_offset, p_vaddr, _p_paddr, _p_filesz, _p_memsz, p_align = (
                struct.unpack_from(f"{endian}IIQQQQQQ", data, off)
            )
        if p_type == PT_LOAD:
            pt_load_segments.append({
                "index": idx,
                "offset": p_offset,
                "vaddr": p_vaddr,
                "align": p_align,
                "align_hex": hex(p_align),
                "aligned_16k": p_align >= PAGE_16K,
            })

    base["pt_load_count"] = len(pt_load_segments)
    base["pt_load_segments"] = pt_load_segments
    if not pt_load_segments:
        base["status"] = "fail"
        base["error"] = "ELF contains no PT_LOAD segments."
        return base

    min_align = min(seg["align"] for seg in pt_load_segments)
    aligned_16k = min_align >= PAGE_16K
    base["min_p_align"] = min_align
    base["min_p_align_hex"] = hex(min_align)
    base["aligned_16k"] = aligned_16k
    base["status"] = "pass" if aligned_16k else "fail"
    return base


def _expected_abi_from_entry(entry_name: str) -> str | None:
    parts = entry_name.split("/")
    if len(parts) >= 3 and parts[0] in ("jni", "lib"):
        return parts[1]
    return None


def check_archive_native_libs(archive: ZipFile, entries: list[str]) -> dict[str, Any]:
    """Check all native .so libraries under jni/<abi>/ inside an AAR or JAR."""
    native_entries = sorted(
        entry
        for entry in entries
        if entry.startswith("jni/") and entry.lower().endswith(".so")
    )

    libraries: list[dict[str, Any]] = []
    elf64_count = 0
    elf32_count = 0
    invalid_elf_count = 0
    failing_elf64_entries: list[str] = []

    for entry in native_entries:
        info = archive.getinfo(entry)
        if info.file_size > MAX_ELF_BYTES:
            libraries.append({
                "entry": entry,
                "expected_abi": _expected_abi_from_entry(entry),
                "detected_abi": None,
                "abi_match": None,
                "elf_class": None,
                "endianness": None,
                "e_machine": None,
                "pt_load_count": 0,
                "min_p_align": None,
                "min_p_align_hex": None,
                "aligned_16k": False,
                "applies_to_android_16k_policy": False,
                "status": "invalid_elf",
                "error": f"Native library exceeds max read limit ({info.file_size} > {MAX_ELF_BYTES} bytes).",
                "pt_load_segments": [],
            })
            invalid_elf_count += 1
            continue

        raw = archive.read(entry)
        report = check_elf_bytes(
            raw,
            entry_name=entry,
            expected_abi=_expected_abi_from_entry(entry),
        )
        libraries.append(report)
        if report["status"] == "invalid_elf":
            invalid_elf_count += 1
        elif report["elf_class"] == 64:
            elf64_count += 1
            if not report["aligned_16k"]:
                failing_elf64_entries.append(entry)
        elif report["elf_class"] == 32:
            elf32_count += 1

    if invalid_elf_count > 0 or failing_elf64_entries:
        status = "fail"
        summary = (
            f"16 KB alignment check failed: {len(failing_elf64_entries)} ELF64 library(s) have "
            f"PT_LOAD p_align < 16384 and {invalid_elf_count} invalid ELF entry(s)."
        )
    elif elf64_count == 0:
        status = "no_64bit_native_libs"
        if elf32_count == 0:
            summary = "No 64-bit native libraries found (0 ELF64 entries, 0 .so entries)."
        else:
            summary = (
                f"No 64-bit native libraries found (0 ELF64 entries; {elf32_count} ELF32 entry(s) "
                "not subject to 64-bit 16 KB page alignment)."
            )
    else:
        status = "pass"
        summary = f"All {elf64_count} 64-bit ELF library(s) satisfy PT_LOAD p_align >= 16384 (16 KB)."

    return {
        "status": status,
        "summary": summary,
        "total_so_count": len(libraries),
        "elf64_count": elf64_count,
        "elf32_count": elf32_count,
        "invalid_elf_count": invalid_elf_count,
        "failing_elf64_entries": failing_elf64_entries,
        "libraries": libraries,
    }
