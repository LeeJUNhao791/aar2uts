"""Pure-Python synthetic builders for JVM .class, ELF32/ELF64, AXML, .jar, and .aar fixtures."""

from __future__ import annotations

import io
import struct
from zipfile import ZipFile

from aar2uts.classfile import ACC_PUBLIC


def _encode_mutf8(text: str) -> bytes:
    return text.encode("utf-8").replace(b"\x00", b"\xc0\x80")


def build_class_bytes(
    internal_name: str,
    *,
    access_flags: int = ACC_PUBLIC | 0x0020,
    super_internal_name: str = "java/lang/Object",
    interfaces: list[str] | None = None,
    fields: list[dict[str, object]] | None = None,
    methods: list[dict[str, object]] | None = None,
    include_long_double_cp: bool = False,
    major_version: int = 52,
) -> bytes:
    """Build a minimal valid JVM .class binary strictly in Python."""
    cp_entries: list[bytes] = []
    utf8_cache: dict[str, int] = {}
    class_cache: dict[str, int] = {}

    def add_utf8(val: str) -> int:
        if val in utf8_cache:
            return utf8_cache[val]
        raw = _encode_mutf8(val)
        cp_entries.append(struct.pack(">BH", 1, len(raw)) + raw)
        idx = len(cp_entries)
        utf8_cache[val] = idx
        return idx

    def add_class(internal: str) -> int:
        if internal in class_cache:
            return class_cache[internal]
        name_idx = add_utf8(internal)
        cp_entries.append(struct.pack(">BH", 7, name_idx))
        idx = len(cp_entries)
        class_cache[internal] = idx
        return idx

    this_idx = add_class(internal_name)
    super_idx = add_class(super_internal_name) if super_internal_name else 0
    iface_indices = [add_class(iface) for iface in (interfaces or [])]

    if include_long_double_cp:
        # CONSTANT_Long (tag 5) and CONSTANT_Double (tag 6) each consume 2 CP slots.
        cp_entries.append(struct.pack(">Bq", 5, 1234567890123))
        cp_entries.append(b"")  # placeholder for second slot
        cp_entries.append(struct.pack(">Bd", 6, 3.14159))
        cp_entries.append(b"")  # placeholder for second slot

    field_records: list[tuple[int, int, int]] = []
    for field in fields or []:
        f_flags = int(field.get("flags", ACC_PUBLIC))
        f_name_idx = add_utf8(str(field["name"]))
        f_desc_idx = add_utf8(str(field["descriptor"]))
        field_records.append((f_flags, f_name_idx, f_desc_idx))

    method_records: list[tuple[int, int, int, list[tuple[int, bytes]]]] = []
    for method in methods or []:
        m_flags = int(method.get("flags", ACC_PUBLIC))
        m_name = str(method["name"])
        m_desc = str(method["descriptor"])
        name_idx = add_utf8(m_name)
        desc_idx = add_utf8(m_desc)
        attrs: list[tuple[int, bytes]] = []
        param_names = method.get("param_names")
        if isinstance(param_names, list) and param_names:
            mp_attr_idx = add_utf8("MethodParameters")
            buf = bytearray([len(param_names)])
            for pname in param_names:
                p_idx = add_utf8(str(pname)) if pname else 0
                buf.extend(struct.pack(">HH", p_idx, 0))
            attrs.append((mp_attr_idx, bytes(buf)))
        method_records.append((m_flags, name_idx, desc_idx, attrs))

    cp_count = len(cp_entries) + 1
    out = bytearray()
    out.extend(struct.pack(">IHHH", 0xCAFEBABE, 0, major_version, cp_count))
    for entry in cp_entries:
        if entry:
            out.extend(entry)

    out.extend(struct.pack(">HHHH", access_flags, this_idx, super_idx, len(iface_indices)))
    for i_idx in iface_indices:
        out.extend(struct.pack(">H", i_idx))

    out.extend(struct.pack(">H", len(field_records)))
    for f_flags, f_name_idx, f_desc_idx in field_records:
        out.extend(struct.pack(">HHHH", f_flags, f_name_idx, f_desc_idx, 0))
    out.extend(struct.pack(">H", len(method_records)))
    for m_flags, name_idx, desc_idx, attrs in method_records:
        out.extend(struct.pack(">HHHH", m_flags, name_idx, desc_idx, len(attrs)))
        for attr_name_idx, attr_bytes in attrs:
            out.extend(struct.pack(">HI", attr_name_idx, len(attr_bytes)))
            out.extend(attr_bytes)

    out.extend(struct.pack(">H", 0))  # class attributes_count = 0
    return bytes(out)


def build_elf_bytes(
    *,
    elf_class: int = 64,
    e_machine: int = 183,
    pt_load_aligns: list[int] | None = None,
    include_non_load_phdr: bool = True,
    little_endian: bool = True,
    p_offset: int = 0,
    p_vaddr: int = 0,
    symbols: list[tuple[str, int, int, int, int]] | None = None,
) -> bytes:
    """Build a minimal valid ELF32 or ELF64 binary with PT_LOAD segments and optional .dynsym."""
    endian = "<" if little_endian else ">"
    aligns = pt_load_aligns if pt_load_aligns is not None else [16384]
    phdrs: list[tuple[int, int]] = [(1, a) for a in aligns]  # PT_LOAD = 1
    if include_non_load_phdr:
        phdrs.append((4, 4))  # PT_NOTE = 4 (must not trigger 16KB failure)

    ei_class = 2 if elf_class == 64 else 1
    ei_data = 1 if little_endian else 2
    e_ident = b"\x7fELF" + bytes([ei_class, ei_data, 1, 0]) + (b"\x00" * 8)

    ehdr_size = 64 if elf_class == 64 else 52
    phentsize = 56 if elf_class == 64 else 32
    shentsize = 64 if elf_class == 64 else 40
    syment_size = 24 if elf_class == 64 else 16

    dynstr = b""
    dynsym_bytes = b""
    shdr_bytes = b""
    e_shoff = 0
    e_shnum = 0
    dynstr_off = ehdr_size + len(phdrs) * phentsize
    dynsym_off = dynstr_off

    if symbols is not None:
        dynstr_buf = bytearray(b"\x00")
        sym_records = [b"\x00" * syment_size]
        for name, bind, sym_type, vis, shndx in symbols:
            name_off = len(dynstr_buf)
            dynstr_buf.extend(name.encode("utf-8") + b"\x00")
            st_info = ((bind & 0x0F) << 4) | (sym_type & 0x0F)
            st_other = vis & 0x03
            if elf_class == 64:
                sym_records.append(struct.pack(f"{endian}IBBHQQ", name_off, st_info, st_other, shndx, 0x1000, 16))
            else:
                sym_records.append(struct.pack(f"{endian}IIIBBH", name_off, 0x1000, 16, st_info, st_other, shndx))
        dynstr = bytes(dynstr_buf)
        dynsym_bytes = b"".join(sym_records)
        dynsym_off = dynstr_off + len(dynstr)
        pad_dynstr = (-len(dynstr)) % 8
        dynsym_off = dynstr_off + len(dynstr) + pad_dynstr
        pad_dynsym = (-len(dynsym_bytes)) % 8
        e_shoff = dynsym_off + len(dynsym_bytes) + pad_dynsym
        e_shnum = 3

        def _shdr(sh_type: int, sh_offset: int, sh_size: int, sh_link: int, sh_entsize: int) -> bytes:
            if elf_class == 64:
                return struct.pack(
                    f"{endian}IIQQQQIIQQ",
                    0, sh_type, 2, 0, sh_offset, sh_size, sh_link, 0, 8, sh_entsize,
                )
            return struct.pack(
                f"{endian}IIIIIIIIII",
                0, sh_type, 2, 0, sh_offset, sh_size, sh_link, 0, 4, sh_entsize,
            )

        shdr_bytes = (
            _shdr(0, 0, 0, 0, 0)
            + _shdr(3, dynstr_off, len(dynstr), 0, 0)
            + _shdr(11, dynsym_off, len(dynsym_bytes), 1, syment_size)
        )
        dynstr_padded = dynstr + (b"\x00" * pad_dynstr)
        dynsym_padded = dynsym_bytes + (b"\x00" * pad_dynsym)
    else:
        dynstr_padded = b""
        dynsym_padded = b""

    if elf_class == 64:
        ehdr = e_ident + struct.pack(
            f"{endian}HHIQQQIHHHHHH",
            3,  # ET_DYN
            e_machine,
            1,  # EV_CURRENT
            0,  # e_entry
            ehdr_size,  # e_phoff
            e_shoff,
            0,  # e_flags
            ehdr_size,
            phentsize,
            len(phdrs),
            shentsize,
            e_shnum,
            0,
        )
        phdr_bytes = b"".join(
            struct.pack(
                f"{endian}IIQQQQQQ",
                p_type,
                5,  # PF_R | PF_X
                p_offset if p_type == 1 else 0,
                p_vaddr if p_type == 1 else 0,
                p_vaddr if p_type == 1 else 0,
                64,
                64,
                p_align,
            )
            for p_type, p_align in phdrs
        )
    else:
        ehdr = e_ident + struct.pack(
            f"{endian}HHIIIIIHHHHHH",
            3,  # ET_DYN
            e_machine,
            1,  # EV_CURRENT
            0,  # e_entry
            ehdr_size,  # e_phoff
            e_shoff,
            0,  # e_flags
            ehdr_size,
            phentsize,
            len(phdrs),
            shentsize,
            e_shnum,
            0,
        )
        phdr_bytes = b"".join(
            struct.pack(
                f"{endian}IIIIIIII",
                p_type,
                p_offset if p_type == 1 else 0,
                p_vaddr if p_type == 1 else 0,
                p_vaddr if p_type == 1 else 0,
                52,
                52,
                5,  # PF_R | PF_X
                p_align,
            )
            for p_type, p_align in phdrs
        )

    return ehdr + phdr_bytes + dynstr_padded + dynsym_padded + shdr_bytes


def build_axml_bytes(
    *,
    package: str,
    min_sdk: int,
    permissions: list[str] | None = None,
    services: list[str] | None = None,
    receivers: list[str] | None = None,
    utf8: bool = True,
) -> bytes:
    """Build a minimal binary Android AXML manifest for parser tests."""
    strings: list[str] = []

    def intern(s: str) -> int:
        if s not in strings:
            strings.append(s)
        return strings.index(s)

    # Pre-register tag and attribute names plus values.
    for fixed in ("manifest", "package", "uses-sdk", "minSdkVersion", "uses-permission", "name",
                  "application", "service", "receiver", "exported", package):
        intern(fixed)
    for perm in permissions or []:
        intern(perm)
    for svc in services or []:
        intern(svc)
    for rcv in receivers or []:
        intern(rcv)

    # Build string pool chunk.
    encoded_entries = bytearray()
    offsets: list[int] = []
    for s in strings:
        offsets.append(len(encoded_entries))
        if utf8:
            raw = s.encode("utf-8")
            encoded_entries.extend(bytes([len(s), len(raw)]))
            encoded_entries.extend(raw)
            encoded_entries.append(0)
        else:
            raw = s.encode("utf-16-le")
            encoded_entries.extend(struct.pack("<H", len(s)))
            encoded_entries.extend(raw)
            encoded_entries.extend(b"\x00\x00")
    while len(encoded_entries) % 4 != 0:
        encoded_entries.append(0)

    sp_header_size = 28
    strings_start = sp_header_size + len(offsets) * 4
    sp_chunk_size = strings_start + len(encoded_entries)
    flags = 0x100 if utf8 else 0
    sp_chunk = (
        struct.pack(
            "<HHIIIIII",
            0x0001,
            sp_header_size,
            sp_chunk_size,
            len(strings),
            0,
            flags,
            strings_start,
            0,
        )
        + b"".join(struct.pack("<I", off) for off in offsets)
        + bytes(encoded_entries)
    )

    def start_elem(tag: str, attrs: list[tuple[str, str | None, int, int]]) -> bytes:
        tag_idx = intern(tag)
        attr_bytes = bytearray()
        for a_name, raw_str, d_type, d_val in attrs:
            a_idx = intern(a_name)
            r_idx = intern(raw_str) if raw_str is not None else 0xFFFFFFFF
            attr_bytes.extend(
                struct.pack("<IIIHBBi", 0xFFFFFFFF, a_idx, r_idx, 8, 0, d_type, d_val)
            )
        chunk_size = 36 + len(attr_bytes)
        return struct.pack(
            "<HHIIIIIHHHHHH",
            0x0102,  # RES_XML_START_ELEMENT_TYPE
            16,
            chunk_size,
            1,
            0xFFFFFFFF,
            0xFFFFFFFF,
            tag_idx,
            20,  # attr_start relative to +16
            20,  # attr_size
            len(attrs),
            0,
            0,
            0,
        ) + bytes(attr_bytes)

    def end_elem(tag: str) -> bytes:
        tag_idx = intern(tag)
        return struct.pack("<HHIIIII", 0x0103, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, tag_idx)

    chunks = bytearray()
    chunks.extend(start_elem("manifest", [("package", package, 0x03, intern(package))]))
    chunks.extend(start_elem("uses-sdk", [("minSdkVersion", None, 0x10, min_sdk)]))
    chunks.extend(end_elem("uses-sdk"))
    for perm in permissions or []:
        chunks.extend(start_elem("uses-permission", [("name", perm, 0x03, intern(perm))]))
        chunks.extend(end_elem("uses-permission"))
    chunks.extend(start_elem("application", []))
    for svc in services or []:
        chunks.extend(start_elem("service", [("name", svc, 0x03, intern(svc)), ("exported", None, 0x12, 0)]))
        chunks.extend(end_elem("service"))
    for rcv in receivers or []:
        chunks.extend(start_elem("receiver", [("name", rcv, 0x03, intern(rcv)), ("exported", None, 0x12, -1)]))
        chunks.extend(end_elem("receiver"))
    chunks.extend(end_elem("application"))
    chunks.extend(end_elem("manifest"))

    total_size = 8 + len(sp_chunk) + len(chunks)
    return struct.pack("<HHI", 0x0003, 8, total_size) + sp_chunk + bytes(chunks)


def build_jar_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with ZipFile(buf, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def build_aar_bytes(
    *,
    manifest_bytes: bytes | None = None,
    classes: dict[str, bytes] | None = None,
    extra_jars: dict[str, dict[str, bytes]] | None = None,
    native_libs: dict[str, bytes] | None = None,
    extra_entries: dict[str, bytes] | None = None,
) -> bytes:
    buf = io.BytesIO()
    with ZipFile(buf, "w") as zf:
        if manifest_bytes is not None:
            zf.writestr("AndroidManifest.xml", manifest_bytes)
        if classes is not None:
            zf.writestr("classes.jar", build_jar_bytes(classes))
        for jar_path, jar_entries in (extra_jars or {}).items():
            zf.writestr(jar_path, build_jar_bytes(jar_entries))
        for lib_path, lib_bytes in (native_libs or {}).items():
            zf.writestr(lib_path, lib_bytes)
        for entry_path, entry_bytes in (extra_entries or {}).items():
            zf.writestr(entry_path, entry_bytes)
    return buf.getvalue()


def build_bridge_class_bytes(
    internal_name: str,
    *,
    method_name: str = "invokeNative",
    method_descriptor: str = "(Ljava/lang/String;)Ljava/lang/String;",
    annotations: list[str] | None = None,
    extra_class_refs: list[str] | None = None,
    invoke_target: tuple[str, str, str, int | None] | None = None,
    major_version: int = 52,
) -> bytes:
    """Build a synthetic JVM .class with optional method annotations, class refs, and invokevirtual bytecode."""
    cp_entries: list[bytes] = []
    utf8_cache: dict[str, int] = {}
    class_cache: dict[str, int] = {}

    def add_utf8(val: str) -> int:
        if val in utf8_cache:
            return utf8_cache[val]
        raw = _encode_mutf8(val)
        cp_entries.append(struct.pack(">BH", 1, len(raw)) + raw)
        idx = len(cp_entries)
        utf8_cache[val] = idx
        return idx

    def add_class(internal: str) -> int:
        if internal in class_cache:
            return class_cache[internal]
        name_idx = add_utf8(internal)
        cp_entries.append(struct.pack(">BH", 7, name_idx))
        idx = len(cp_entries)
        class_cache[internal] = idx
        return idx

    this_idx = add_class(internal_name)
    super_idx = add_class("java/lang/Object")
    for ref in extra_class_refs or []:
        add_class(ref)

    m_name_idx = add_utf8(method_name)
    m_desc_idx = add_utf8(method_descriptor)
    attrs: list[tuple[int, bytes]] = []

    if annotations:
        rv_idx = add_utf8("RuntimeVisibleAnnotations")
        ann_buf = bytearray(struct.pack(">H", len(annotations)))
        for ann_desc in annotations:
            ann_buf.extend(struct.pack(">HH", add_utf8(ann_desc), 0))
        attrs.append((rv_idx, bytes(ann_buf)))

    if invoke_target is not None:
        owner, ref_name, ref_desc, const_arg = invoke_target
        owner_idx = add_class(owner)
        ref_name_idx = add_utf8(ref_name)
        ref_desc_idx = add_utf8(ref_desc)
        cp_entries.append(struct.pack(">BHH", 12, ref_name_idx, ref_desc_idx))
        nat_idx = len(cp_entries)
        cp_entries.append(struct.pack(">BHH", 10, owner_idx, nat_idx))
        mref_idx = len(cp_entries)
        bc = bytearray()
        if const_arg == 0:
            bc.append(0x03)  # iconst_0
        elif const_arg == 1:
            bc.append(0x04)  # iconst_1
        elif const_arg is not None and -128 <= const_arg <= 127:
            bc.extend(struct.pack(">Bb", 0x10, const_arg))
        bc.extend(struct.pack(">BH", 0xB6, mref_idx))
        bc.append(0xB1)  # return
        code_idx = add_utf8("Code")
        code_bytes = struct.pack(">HHI", 2, 2, len(bc)) + bytes(bc) + struct.pack(">HH", 0, 0)
        attrs.append((code_idx, code_bytes))

    out = bytearray(struct.pack(">IHHH", 0xCAFEBABE, 0, major_version, len(cp_entries) + 1))
    for entry in cp_entries:
        out.extend(entry)
    out.extend(struct.pack(">HHHH", ACC_PUBLIC | 0x0020, this_idx, super_idx, 0))
    out.extend(struct.pack(">HH", 0, 1))  # 0 fields, 1 method
    out.extend(struct.pack(">HHHH", ACC_PUBLIC, m_name_idx, m_desc_idx, len(attrs)))
    for attr_name_idx, attr_data in attrs:
        out.extend(struct.pack(">HI", attr_name_idx, len(attr_data)) + attr_data)
    out.extend(struct.pack(">H", 0))  # 0 class attrs
    return bytes(out)
