"""Pure-Python ELF32/ELF64 PT_LOAD alignment checker for Android 16 KB page support."""

from __future__ import annotations

import hashlib
import struct
from typing import Any
from zipfile import ZipFile

PAGE_16K = 16384
PT_LOAD = 1
SHT_STRTAB = 3
SHT_DYNSYM = 11
STB_GLOBAL = 1
STB_WEAK = 2
STT_NOTYPE = 0
STT_FUNC = 2
STV_DEFAULT = 0
STV_PROTECTED = 3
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


def is_jni_symbol(name: str) -> bool:
    """Return True if an exported symbol is JNI_OnLoad or a Java_* native binding."""
    return name == "JNI_OnLoad" or name.startswith("Java_")


def _read_cstr(strtab: bytes, offset: int) -> str:
    if offset <= 0 or offset >= len(strtab):
        return ""
    end = strtab.find(b"\x00", offset)
    raw = strtab[offset:] if end == -1 else strtab[offset:end]
    return raw.decode("utf-8", errors="replace")


def _parse_elf_dynsym(data: bytes, endian: str, elf_bits: int) -> tuple[bool, list[dict[str, Any]], str | None]:
    if elf_bits == 32:
        e_shoff = struct.unpack_from(f"{endian}I", data, 32)[0]
        e_shentsize, e_shnum = struct.unpack_from(f"{endian}HH", data, 46)
        shdr_s = struct.Struct(f"{endian}IIIIIIIIII")
        sym_s = struct.Struct(f"{endian}IIIBBH")
    else:
        e_shoff = struct.unpack_from(f"{endian}Q", data, 40)[0]
        e_shentsize, e_shnum = struct.unpack_from(f"{endian}HH", data, 58)
        shdr_s = struct.Struct(f"{endian}IIQQQQIIQQ")
        sym_s = struct.Struct(f"{endian}IBBHQQ")

    if e_shoff == 0 or e_shnum == 0:
        return False, [], None
    if e_shnum >= 0xFF00 or e_shentsize < shdr_s.size or e_shoff + e_shnum * e_shentsize > len(data):
        return True, [], "ELF section header table exceeds file bounds."

    sections = [shdr_s.unpack_from(data, e_shoff + idx * e_shentsize) for idx in range(e_shnum)]
    exported: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for sec in sections:
        _sh_name, sh_type, _sh_flags, _sh_addr, sh_offset, sh_size, sh_link, _sh_info, _align, sh_entsize = sec
        if sh_type != SHT_DYNSYM:
            continue
        if sh_link >= len(sections):
            return True, [], "SHT_DYNSYM sh_link points past section table."
        str_sec = sections[sh_link]
        if str_sec[1] != SHT_STRTAB:
            return True, [], "SHT_DYNSYM sh_link does not reference SHT_STRTAB."
        str_off, str_size = str_sec[4], str_sec[5]
        if sh_offset + sh_size > len(data) or str_off + str_size > len(data):
            return True, [], ".dynsym or .dynstr section exceeds file bounds."

        entsize = sh_entsize if sh_entsize >= sym_s.size else sym_s.size
        if entsize == 0:
            continue
        dynstr = data[str_off : str_off + str_size]
        sym_count = sh_size // entsize
        for sym_idx in range(sym_count):
            fields = sym_s.unpack_from(data, sh_offset + sym_idx * entsize)
            if elf_bits == 64:
                st_name, st_info, st_other, st_shndx, _st_val, _st_sz = fields
            else:
                st_name, _st_val, _st_sz, st_info, st_other, st_shndx = fields
            if st_shndx == 0 or st_name == 0:
                continue
            bind = st_info >> 4
            sym_type = st_info & 0x0F
            vis = st_other & 0x03
            if bind not in (STB_GLOBAL, STB_WEAK) or vis not in (STV_DEFAULT, STV_PROTECTED):
                continue
            name = _read_cstr(dynstr, st_name)
            if not name:
                continue
            jni = is_jni_symbol(name)
            if sym_type == STT_FUNC or (sym_type == STT_NOTYPE and jni):
                binding_str = "GLOBAL" if bind == STB_GLOBAL else "WEAK"
                type_str = "FUNC" if sym_type == STT_FUNC else "NOTYPE"
                key = (name, binding_str)
                if key not in seen:
                    seen.add(key)
                    exported.append({
                        "name": name,
                        "binding": binding_str,
                        "sym_type": type_str,
                        "is_jni": jni,
                    })

    exported.sort(key=lambda item: (not item["is_jni"], item["name"], item["binding"]))
    return True, exported, None


def inspect_elf_for_upgrade(
    data: bytes,
    *,
    entry_name: str,
    expected_abi: str | None = None,
) -> dict[str, Any]:
    """Inspect ELF PT_LOAD 16 KB alignment (with congruence) plus .dynsym JNI symbols."""
    report = check_elf_bytes(data, entry_name=entry_name, expected_abi=expected_abi)
    report["sha256"] = hashlib.sha256(data).hexdigest()
    abi = expected_abi or _expected_abi_from_entry(entry_name) or "unknown"
    lib_name = entry_name.rsplit("/", 1)[-1]
    report["abi"] = abi
    report["library"] = lib_name
    report["section_headers_present"] = False
    report["exported_symbols"] = []
    report["jni_symbols"] = []
    report["non_jni_symbols"] = []
    report["alignment_issues"] = []

    if report["status"] == "invalid_elf":
        return report

    elf_bits = report["elf_class"]
    endian = "<" if report["endianness"] == "little" else ">"
    if elf_bits == 64:
        issues: list[dict[str, Any]] = []
        for seg in report["pt_load_segments"]:
            p_align = seg["align"]
            p_offset = seg["offset"]
            p_vaddr = seg["vaddr"]
            power_of_two = p_align > 0 and (p_align & (p_align - 1)) == 0
            congruent = power_of_two and ((p_offset - p_vaddr) % p_align == 0)
            seg_ok = p_align >= PAGE_16K and congruent
            seg["congruent"] = congruent
            seg["aligned_16k"] = seg_ok
            if not seg_ok:
                issues.append({
                    "segment_index": seg["index"],
                    "p_align": p_align,
                    "p_offset": p_offset,
                    "p_vaddr": p_vaddr,
                    "required_align": PAGE_16K,
                    "congruent": congruent,
                })
        report["alignment_issues"] = issues
        if report["pt_load_count"] > 0:
            aligned = len(issues) == 0
            report["aligned_16k"] = aligned
            report["status"] = "pass" if aligned else "fail"

    sh_present, exported, sym_err = _parse_elf_dynsym(data, endian, elf_bits)
    report["section_headers_present"] = sh_present
    report["exported_symbols"] = exported
    report["jni_symbols"] = sorted({sym["name"] for sym in exported if sym["is_jni"]})
    report["non_jni_symbols"] = sorted({sym["name"] for sym in exported if not sym["is_jni"]})
    if sym_err:
        report["symbol_error"] = sym_err
    return report


def scan_archive_elf_details(
    archive: ZipFile,
    entries: list[str],
) -> dict[tuple[str, str], dict[str, Any]]:
    """Scan all native .so libraries under jni/<abi>/ or lib/<abi>/ for upgrade diffing."""
    libraries: dict[tuple[str, str], dict[str, Any]] = {}
    for entry in sorted(entries):
        parts = entry.split("/")
        if len(parts) != 3 or parts[0] not in ("jni", "lib") or not parts[2].lower().endswith(".so"):
            continue
        abi, lib_name = parts[1], parts[2]
        key = (abi, lib_name)
        if key in libraries:
            continue
        info = archive.getinfo(entry)
        if info.file_size > MAX_ELF_BYTES:
            libraries[key] = {
                "entry": entry,
                "abi": abi,
                "library": lib_name,
                "expected_abi": abi,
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
                "alignment_issues": [],
                "section_headers_present": False,
                "exported_symbols": [],
                "jni_symbols": [],
                "non_jni_symbols": [],
            }
            continue
        raw = archive.read(entry)
        libraries[key] = inspect_elf_for_upgrade(raw, entry_name=entry, expected_abi=abi)
    return libraries
