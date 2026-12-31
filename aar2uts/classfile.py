"""Pure-Python JVM .class bytecode parser and descriptor mapper with optional javap fallback."""

from __future__ import annotations

from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
from typing import Any

CLASS_MAGIC = 0xCAFEBABE

ACC_PUBLIC = 0x0001
ACC_PRIVATE = 0x0002
ACC_PROTECTED = 0x0004
ACC_STATIC = 0x0008
ACC_FINAL = 0x0010
ACC_SUPER = 0x0020
ACC_BRIDGE = 0x0040
ACC_VARARGS = 0x0080
ACC_NATIVE = 0x0100
ACC_INTERFACE = 0x0200
ACC_ABSTRACT = 0x0400
ACC_SYNTHETIC = 0x1000
ACC_ANNOTATION = 0x2000
ACC_ENUM = 0x4000
ACC_MODULE = 0x8000

_TAG_UTF8 = 1
_TAG_INTEGER = 3
_TAG_FLOAT = 4
_TAG_LONG = 5
_TAG_DOUBLE = 6
_TAG_CLASS = 7
_TAG_STRING = 8
_TAG_FIELDREF = 9
_TAG_METHODREF = 10
_TAG_INTERFACE_METHODREF = 11
_TAG_NAME_AND_TYPE = 12
_TAG_METHOD_HANDLE = 15
_TAG_METHOD_TYPE = 16
_TAG_DYNAMIC = 17
_TAG_INVOKE_DYNAMIC = 18
_TAG_MODULE = 19
_TAG_PACKAGE = 20

_FIXED_CP_SIZES: dict[int, int] = {
    _TAG_INTEGER: 4,
    _TAG_FLOAT: 4,
    _TAG_LONG: 8,
    _TAG_DOUBLE: 8,
    _TAG_CLASS: 2,
    _TAG_STRING: 2,
    _TAG_FIELDREF: 4,
    _TAG_METHODREF: 4,
    _TAG_INTERFACE_METHODREF: 4,
    _TAG_NAME_AND_TYPE: 4,
    _TAG_METHOD_HANDLE: 3,
    _TAG_METHOD_TYPE: 2,
    _TAG_DYNAMIC: 4,
    _TAG_INVOKE_DYNAMIC: 4,
    _TAG_MODULE: 2,
    _TAG_PACKAGE: 2,
}

_PRIMITIVE_JAVA_NAMES: dict[str, str] = {
    "V": "void",
    "Z": "boolean",
    "B": "byte",
    "S": "short",
    "I": "int",
    "J": "long",
    "F": "float",
    "D": "double",
    "C": "char",
}

_NUMBER_DESCRIPTORS = frozenset({
    "B",
    "S",
    "I",
    "J",
    "F",
    "D",
    "Ljava/lang/Byte;",
    "Ljava/lang/Short;",
    "Ljava/lang/Integer;",
    "Ljava/lang/Long;",
    "Ljava/lang/Float;",
    "Ljava/lang/Double;",
    "Ljava/lang/Number;",
})

_STRING_DESCRIPTORS = frozenset({
    "C",
    "Ljava/lang/Character;",
    "Ljava/lang/String;",
    "Ljava/lang/CharSequence;",
})

_BOOLEAN_DESCRIPTORS = frozenset({
    "Z",
    "Ljava/lang/Boolean;",
})

_VOID_DESCRIPTORS = frozenset({
    "V",
    "Ljava/lang/Void;",
})

_ARRAY_OBJECT_DESCRIPTORS = frozenset({
    "Ljava/util/List;",
    "Ljava/util/ArrayList;",
    "Ljava/util/LinkedList;",
    "Ljava/util/Collection;",
    "Ljava/util/Set;",
    "Ljava/util/HashSet;",
})

_CALLBACK_SUFFIXES = (
    "Listener",
    "Callback",
    "Observer",
    "Handler",
    "Delegate",
    "Notifier",
    "Watcher",
    "Receiver",
)

_JAVAP_METHOD_RE = re.compile(
    r"^\s*public\s+(?:(static)\s+)?(?:abstract\s+)?(?:synchronized\s+)?(?:final\s+)?"
    r"([^\s(]+)\s+([A-Za-z_$][A-Za-z0-9_$]*)\(([^)]*)\)"
)


class ClassParseError(ValueError):
    """Raised when a .class buffer cannot be decoded."""


def _decode_mutf8(raw: bytes) -> str:
    # Modified UTF-8 encodes U+0000 as 0xC0 0x80.
    normalized = raw.replace(b"\xc0\x80", b"\x00")
    return normalized.decode("utf-8", errors="replace")


def parse_type_descriptor(desc: str, start: int = 0) -> tuple[str, int]:
    """Parse one JVM field/parameter type descriptor starting at `start`."""
    if start >= len(desc):
        raise ClassParseError(f"Empty or truncated JVM descriptor: {desc!r}")
    ch = desc[start]
    if ch in _PRIMITIVE_JAVA_NAMES:
        return desc[start : start + 1], start + 1
    if ch == "[":
        elem_desc, next_pos = parse_type_descriptor(desc, start + 1)
        if elem_desc == "V":
            raise ClassParseError(f"Invalid void array descriptor: {desc!r}")
        return "[" + elem_desc, next_pos
    if ch == "L":
        semi = desc.find(";", start + 1)
        if semi <= start + 1:
            raise ClassParseError(f"Unterminated object descriptor: {desc!r}")
        return desc[start : semi + 1], semi + 1
    raise ClassParseError(f"Unsupported JVM descriptor token {ch!r} in {desc!r}")


def parse_method_descriptor(desc: str) -> tuple[list[str], str]:
    """Parse a JVM method descriptor '(...)R' into (param_descriptors, return_descriptor)."""
    if not desc.startswith("("):
        raise ClassParseError(f"Method descriptor must start with '(': {desc!r}")
    close = desc.find(")")
    if close < 1:
        raise ClassParseError(f"Method descriptor missing ')': {desc!r}")
    params: list[str] = []
    pos = 1
    while pos < close:
        param_desc, pos = parse_type_descriptor(desc, pos)
        if param_desc == "V":
            raise ClassParseError(f"Void is invalid as method parameter in {desc!r}")
        params.append(param_desc)
    if pos != close:
        raise ClassParseError(f"Malformed parameter list in {desc!r}")
    ret_desc, end_pos = parse_type_descriptor(desc, close + 1)
    if end_pos != len(desc):
        raise ClassParseError(f"Trailing characters in method descriptor {desc!r}")
    return params, ret_desc


def jvm_type_to_java(desc: str) -> str:
    """Convert a single JVM type descriptor to readable Java source type name."""
    if desc in _PRIMITIVE_JAVA_NAMES:
        return _PRIMITIVE_JAVA_NAMES[desc]
    if desc.startswith("["):
        return f"{jvm_type_to_java(desc[1:])}[]"
    if desc.startswith("L") and desc.endswith(";"):
        return desc[1:-1].replace("/", ".")
    return desc


def jvm_type_to_uts(desc: str, known_classes: set[str] | None = None) -> str:
    """Map a single JVM type descriptor to a TypeScript/UTS type string."""
    if desc in _VOID_DESCRIPTORS:
        return "void"
    if desc in _BOOLEAN_DESCRIPTORS:
        return "boolean"
    if desc in _NUMBER_DESCRIPTORS:
        return "number"
    if desc in _STRING_DESCRIPTORS:
        return "string"
    if desc in _ARRAY_OBJECT_DESCRIPTORS:
        return "Array<any>"
    if desc.startswith("["):
        elem = jvm_type_to_uts(desc[1:], known_classes=known_classes)
        return f"Array<{elem}>"
    if desc.startswith("L") and desc.endswith(";"):
        java_name = desc[1:-1].replace("/", ".")
        if known_classes is not None and java_name in known_classes:
            return java_name.rsplit(".", 1)[-1]
        return "any"
    return "any"


def _java_source_type_to_descriptor(type_name: str) -> str:
    t = type_name.strip()
    dims = 0
    while t.endswith("[]"):
        dims += 1
        t = t[:-2].strip()
    rev_primitives = {v: k for k, v in _PRIMITIVE_JAVA_NAMES.items()}
    if t in rev_primitives:
        base = rev_primitives[t]
    else:
        base = f"L{t.replace('.', '/')};"
    return ("[" * dims) + base


class _ByteReader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def read_u1(self) -> int:
        if self.pos + 1 > len(self.data):
            raise ClassParseError("Unexpected end of .class data (u1).")
        val = self.data[self.pos]
        self.pos += 1
        return val

    def read_u2(self) -> int:
        if self.pos + 2 > len(self.data):
            raise ClassParseError("Unexpected end of .class data (u2).")
        val = struct.unpack_from(">H", self.data, self.pos)[0]
        self.pos += 2
        return val

    def read_u4(self) -> int:
        if self.pos + 4 > len(self.data):
            raise ClassParseError("Unexpected end of .class data (u4).")
        val = struct.unpack_from(">I", self.data, self.pos)[0]
        self.pos += 4
        return val

    def read_bytes(self, length: int) -> bytes:
        if length < 0 or self.pos + length > len(self.data):
            raise ClassParseError("Unexpected end of .class data (bytes).")
        chunk = self.data[self.pos : self.pos + length]
        self.pos += length
        return chunk


def _resolve_utf8(cp: list[Any], index: int) -> str | None:
    if index <= 0 or index >= len(cp):
        return None
    entry = cp[index]
    if isinstance(entry, tuple) and entry[0] == _TAG_UTF8:
        return entry[1]
    return None


def _resolve_class_name(cp: list[Any], index: int) -> str | None:
    if index == 0 or index >= len(cp):
        return None
    entry = cp[index]
    if isinstance(entry, tuple) and entry[0] == _TAG_CLASS:
        internal = _resolve_utf8(cp, entry[1])
        return internal.replace("/", ".") if internal else None
    return None


def _parse_method_parameters_attr(attr_data: bytes, cp: list[Any]) -> list[str | None]:
    if not attr_data:
        return []
    count = attr_data[0]
    names: list[str | None] = []
    pos = 1
    for _ in range(count):
        if pos + 4 > len(attr_data):
            break
        name_idx, _acc_flags = struct.unpack_from(">HH", attr_data, pos)
        pos += 4
        names.append(_resolve_utf8(cp, name_idx) if name_idx != 0 else None)
    return names


def _class_kind(access_flags: int) -> str:
    if access_flags & ACC_ANNOTATION:
        return "annotation"
    if access_flags & ACC_INTERFACE:
        return "interface"
    if access_flags & ACC_ENUM:
        return "enum"
    if access_flags & ACC_ABSTRACT:
        return "abstract_class"
    return "class"


def _callback_reasons(java_name: str, kind: str, is_public: bool) -> list[str]:
    if not is_public:
        return []
    simple = java_name.rsplit(".", 1)[-1]
    reasons: list[str] = []
    if kind == "interface":
        reasons.append("public_interface")
        for suffix in _CALLBACK_SUFFIXES:
            if simple.endswith(suffix):
                reasons.append(f"name_pattern:{suffix}")
                break
    elif kind == "abstract_class":
        for suffix in _CALLBACK_SUFFIXES:
            if simple.endswith(suffix):
                reasons.append("public_abstract_class")
                reasons.append(f"name_pattern:{suffix}")
                break
    return reasons


def _visibility(flags: int) -> str:
    if flags & ACC_PUBLIC:
        return "public"
    if flags & ACC_PROTECTED:
        return "protected"
    if flags & ACC_PRIVATE:
        return "private"
    return "package"


def _parse_class_raw(data: bytes) -> dict[str, Any]:
    """Decode raw JVM .class headers, constant pool, fields, and methods."""
    reader = _ByteReader(data)
    magic = reader.read_u4()
    if magic != CLASS_MAGIC:
        raise ClassParseError(f"Invalid .class magic: 0x{magic:08x} (expected 0xCAFEBABE).")

    minor_version = reader.read_u2()
    major_version = reader.read_u2()
    cp_count = reader.read_u2()
    if cp_count < 1:
        raise ClassParseError(f"Invalid constant_pool_count: {cp_count}")

    cp: list[Any] = [None] * cp_count
    idx = 1
    while idx < cp_count:
        tag = reader.read_u1()
        if tag == _TAG_UTF8:
            length = reader.read_u2()
            cp[idx] = (_TAG_UTF8, _decode_mutf8(reader.read_bytes(length)))
            idx += 1
        elif tag == _TAG_CLASS:
            cp[idx] = (_TAG_CLASS, reader.read_u2())
            idx += 1
        elif tag == _TAG_NAME_AND_TYPE:
            cp[idx] = (_TAG_NAME_AND_TYPE, reader.read_u2(), reader.read_u2())
            idx += 1
        elif tag in _FIXED_CP_SIZES:
            reader.read_bytes(_FIXED_CP_SIZES[tag])
            cp[idx] = (tag,)
            idx += 2 if tag in (_TAG_LONG, _TAG_DOUBLE) else 1
        else:
            raise ClassParseError(f"Unknown constant pool tag {tag} at index {idx}.")

    access_flags = reader.read_u2()
    this_class_idx = reader.read_u2()
    super_class_idx = reader.read_u2()

    java_name = _resolve_class_name(cp, this_class_idx)
    if not java_name:
        raise ClassParseError("Could not resolve this_class name from constant pool.")
    super_name = _resolve_class_name(cp, super_class_idx)

    interfaces_count = reader.read_u2()
    interfaces: list[str] = []
    for _ in range(interfaces_count):
        iface_name = _resolve_class_name(cp, reader.read_u2())
        if iface_name:
            interfaces.append(iface_name)

    fields_count = reader.read_u2()
    raw_fields: list[dict[str, Any]] = []
    for _ in range(fields_count):
        f_flags = reader.read_u2()
        f_name = _resolve_utf8(cp, reader.read_u2()) or ""
        f_desc = _resolve_utf8(cp, reader.read_u2()) or ""
        attr_count = reader.read_u2()
        for _ in range(attr_count):
            reader.read_u2()
            attr_len = reader.read_u4()
            reader.read_bytes(attr_len)
        raw_fields.append({"flags": f_flags, "name": f_name, "descriptor": f_desc})

    methods_count = reader.read_u2()
    raw_methods: list[dict[str, Any]] = []
    for _ in range(methods_count):
        m_flags = reader.read_u2()
        m_name = _resolve_utf8(cp, reader.read_u2()) or ""
        m_desc = _resolve_utf8(cp, reader.read_u2()) or ""
        attr_count = reader.read_u2()
        param_names: list[str | None] = []
        for _ in range(attr_count):
            attr_name = _resolve_utf8(cp, reader.read_u2())
            attr_len = reader.read_u4()
            attr_bytes = reader.read_bytes(attr_len)
            if attr_name == "MethodParameters":
                param_names = _parse_method_parameters_attr(attr_bytes, cp)
        raw_methods.append({
            "flags": m_flags,
            "name": m_name,
            "descriptor": m_desc,
            "param_names": param_names,
        })

    return {
        "java_name": java_name,
        "super_name": super_name,
        "interfaces": interfaces,
        "access_flags": access_flags,
        "major_version": major_version,
        "minor_version": minor_version,
        "raw_fields": raw_fields,
        "raw_methods": raw_methods,
    }


def _build_parsed_method(
    raw_m: dict[str, Any],
    *,
    known_classes: set[str] | None = None,
    include_modifiers: bool = False,
) -> dict[str, Any]:
    m_flags = raw_m["flags"]
    m_name = raw_m["name"]
    m_desc = raw_m["descriptor"]
    param_names = raw_m["param_names"]
    param_descs, ret_desc = parse_method_descriptor(m_desc)
    params: list[dict[str, str]] = []
    for p_idx, p_desc in enumerate(param_descs):
        p_name = (
            param_names[p_idx]
            if p_idx < len(param_names) and param_names[p_idx]
            else f"arg{p_idx}"
        )
        params.append({
            "name": p_name,
            "descriptor": p_desc,
            "java_type": jvm_type_to_java(p_desc),
            "uts_type": jvm_type_to_uts(p_desc, known_classes=known_classes),
        })

    method_obj: dict[str, Any] = {
        "name": m_name,
        "descriptor": m_desc,
        "is_static": bool(m_flags & ACC_STATIC),
        "is_varargs": bool(m_flags & ACC_VARARGS),
        "return_descriptor": ret_desc,
        "return_java_type": jvm_type_to_java(ret_desc),
        "return_uts_type": jvm_type_to_uts(ret_desc, known_classes=known_classes),
        "params": params,
    }
    if include_modifiers:
        method_obj.update({
            "visibility": _visibility(m_flags),
            "is_final": bool(m_flags & ACC_FINAL),
            "is_abstract": bool(m_flags & ACC_ABSTRACT),
            "is_native": bool(m_flags & ACC_NATIVE),
        })
    return method_obj


def parse_class_bytes(
    data: bytes,
    *,
    known_classes: set[str] | None = None,
) -> dict[str, Any]:
    """Parse JVM .class bytecode strictly using Python stdlib."""
    raw = _parse_class_raw(data)
    constructors: list[dict[str, Any]] = []
    methods: list[dict[str, Any]] = []
    for raw_m in raw["raw_methods"]:
        m_flags = raw_m["flags"]
        if raw_m["name"] == "<clinit>":
            continue
        if not (m_flags & ACC_PUBLIC):
            continue
        if m_flags & (ACC_SYNTHETIC | ACC_BRIDGE):
            continue
        method_obj = _build_parsed_method(raw_m, known_classes=known_classes)
        if raw_m["name"] == "<init>":
            constructors.append(method_obj)
        else:
            methods.append(method_obj)

    access_flags = raw["access_flags"]
    java_name = raw["java_name"]
    kind = _class_kind(access_flags)
    is_public = bool(access_flags & ACC_PUBLIC)
    is_synthetic = bool(access_flags & ACC_SYNTHETIC)
    pkg, _, simple = java_name.rpartition(".")
    cb_reasons = _callback_reasons(java_name, kind, is_public and not is_synthetic)

    return {
        "java_name": java_name,
        "simple_name": simple,
        "package": pkg,
        "kind": kind,
        "is_public": is_public,
        "is_synthetic": is_synthetic,
        "is_callback_candidate": bool(cb_reasons),
        "callback_reasons": cb_reasons,
        "super_class": raw["super_name"],
        "interfaces": raw["interfaces"],
        "major_version": raw["major_version"],
        "minor_version": raw["minor_version"],
        "constructors": constructors,
        "methods": methods,
        "parser_engine": "python",
    }


def parse_class_api_surface(data: bytes) -> dict[str, Any]:
    """Parse public and protected JVM class, field, and method surface for compatibility diffing."""
    raw = _parse_class_raw(data)
    access_flags = raw["access_flags"]
    java_name = raw["java_name"]
    pkg, _, simple = java_name.rpartition(".")

    fields: list[dict[str, Any]] = []
    for raw_f in raw["raw_fields"]:
        f_flags = raw_f["flags"]
        if f_flags & ACC_SYNTHETIC:
            continue
        vis = _visibility(f_flags)
        if vis not in ("public", "protected"):
            continue
        f_desc = raw_f["descriptor"]
        parse_type_descriptor(f_desc)
        fields.append({
            "name": raw_f["name"],
            "descriptor": f_desc,
            "java_type": jvm_type_to_java(f_desc),
            "visibility": vis,
            "is_static": bool(f_flags & ACC_STATIC),
            "is_final": bool(f_flags & ACC_FINAL),
        })

    methods: list[dict[str, Any]] = []
    for raw_m in raw["raw_methods"]:
        m_flags = raw_m["flags"]
        if raw_m["name"] == "<clinit>":
            continue
        if m_flags & (ACC_SYNTHETIC | ACC_BRIDGE):
            continue
        vis = _visibility(m_flags)
        if vis not in ("public", "protected"):
            continue
        methods.append(_build_parsed_method(raw_m, include_modifiers=True))

    return {
        "java_name": java_name,
        "simple_name": simple,
        "package": pkg,
        "kind": _class_kind(access_flags),
        "visibility": _visibility(access_flags),
        "is_public": bool(access_flags & ACC_PUBLIC),
        "is_interface": bool(access_flags & ACC_INTERFACE),
        "is_final": bool(access_flags & ACC_FINAL),
        "is_abstract": bool(access_flags & ACC_ABSTRACT),
        "is_enum": bool(access_flags & ACC_ENUM),
        "is_annotation": bool(access_flags & ACC_ANNOTATION),
        "is_synthetic": bool(access_flags & ACC_SYNTHETIC),
        "is_module": bool(access_flags & ACC_MODULE),
        "super_class": raw["super_name"],
        "interfaces": sorted(raw["interfaces"]),
        "major_version": raw["major_version"],
        "minor_version": raw["minor_version"],
        "fields": fields,
        "methods": methods,
    }


def _skip_annotation_element_value(reader: _ByteReader, depth: int = 0) -> None:
    if depth > 32:
        raise ClassParseError("Annotation nesting depth exceeded.")
    tag = chr(reader.read_u1())
    if tag in ("B", "C", "D", "F", "I", "J", "S", "Z", "s", "c"):
        reader.read_u2()
    elif tag == "e":
        reader.read_u2()
        reader.read_u2()
    elif tag == "@":
        reader.read_u2()
        num_pairs = reader.read_u2()
        for _ in range(num_pairs):
            reader.read_u2()
            _skip_annotation_element_value(reader, depth + 1)
    elif tag == "[":
        num_vals = reader.read_u2()
        for _ in range(num_vals):
            _skip_annotation_element_value(reader, depth + 1)
    else:
        raise ClassParseError(f"Unknown annotation element_value tag: {tag!r}")


def _parse_runtime_annotations(attr_data: bytes, cp: list[Any]) -> list[str]:
    """Decode JVMS RuntimeVisibleAnnotations / RuntimeInvisibleAnnotations descriptors."""
    reader = _ByteReader(attr_data)
    num_annotations = reader.read_u2()
    descriptors: list[str] = []
    for _ in range(num_annotations):
        type_idx = reader.read_u2()
        desc = _resolve_utf8(cp, type_idx)
        if desc:
            descriptors.append(desc)
        num_pairs = reader.read_u2()
        for _ in range(num_pairs):
            reader.read_u2()
            _skip_annotation_element_value(reader, 1)
    return descriptors


def _scan_code_bool_int_invocations(
    code_bytes: bytes,
    cp_method_refs: dict[int, tuple[str, str, str]],
) -> list[tuple[str, str, str, int | None]]:
    """Return (owner, name, desc, pushed_const_int_or_None) for invokevirtual calls in a Code attribute."""
    if len(code_bytes) < 8:
        return []
    code_len = struct.unpack_from(">I", code_bytes, 4)[0]
    start = 8
    end = min(len(code_bytes), start + code_len)
    bytecode = code_bytes[start:end]
    hits: list[tuple[str, str, str, int | None]] = []
    pos = 0
    prev_const: int | None = None
    while pos < len(bytecode):
        op = bytecode[pos]
        if op == 0x03:  # iconst_0
            prev_const = 0
            pos += 1
        elif op == 0x04:  # iconst_1
            prev_const = 1
            pos += 1
        elif op in (0x05, 0x06, 0x07, 0x08):  # iconst_2..iconst_5
            prev_const = op - 3
            pos += 1
        elif op == 0x10 and pos + 2 <= len(bytecode):  # bipush
            val = bytecode[pos + 1]
            prev_const = val - 256 if val >= 128 else val
            pos += 2
        elif op == 0x11 and pos + 3 <= len(bytecode):  # sipush
            prev_const = struct.unpack_from(">h", bytecode, pos + 1)[0]
            pos += 3
        elif op in (0xB6, 0xB7, 0xB8, 0xB9) and pos + 3 <= len(bytecode):
            idx = struct.unpack_from(">H", bytecode, pos + 1)[0]
            ref = cp_method_refs.get(idx)
            if ref is not None:
                hits.append((ref[0], ref[1], ref[2], prev_const))
            prev_const = None
            pos += 5 if op == 0xB9 else 3
        else:
            prev_const = None
            pos += 1
    return hits


def inspect_class_bridge_surface(data: bytes) -> dict[str, Any]:
    """Inspect JVM .class bytecode for WebView/@JavascriptInterface/Intent/reflection bridge risks."""
    reader = _ByteReader(data)
    magic = reader.read_u4()
    if magic != CLASS_MAGIC:
        raise ClassParseError(f"Invalid .class magic: 0x{magic:08x} (expected 0xCAFEBABE).")
    _minor = reader.read_u2()
    _major = reader.read_u2()
    cp_count = reader.read_u2()
    if cp_count < 1:
        raise ClassParseError(f"Invalid constant_pool_count: {cp_count}")

    cp: list[Any] = [None] * cp_count
    idx = 1
    while idx < cp_count:
        tag = reader.read_u1()
        if tag == _TAG_UTF8:
            length = reader.read_u2()
            cp[idx] = (_TAG_UTF8, _decode_mutf8(reader.read_bytes(length)))
            idx += 1
        elif tag == _TAG_CLASS:
            cp[idx] = (_TAG_CLASS, reader.read_u2())
            idx += 1
        elif tag == _TAG_NAME_AND_TYPE:
            cp[idx] = (_TAG_NAME_AND_TYPE, reader.read_u2(), reader.read_u2())
            idx += 1
        elif tag in (_TAG_METHODREF, _TAG_INTERFACE_METHODREF, _TAG_FIELDREF):
            class_idx = reader.read_u2()
            nat_idx = reader.read_u2()
            cp[idx] = (tag, class_idx, nat_idx)
            idx += 1
        elif tag in _FIXED_CP_SIZES:
            reader.read_bytes(_FIXED_CP_SIZES[tag])
            cp[idx] = (tag,)
            idx += 2 if tag in (_TAG_LONG, _TAG_DOUBLE) else 1
        else:
            raise ClassParseError(f"Unknown constant pool tag {tag} at index {idx}.")

    cp_class_refs: set[str] = set()
    cp_method_refs: dict[int, tuple[str, str, str]] = {}
    cp_field_refs: set[tuple[str, str, str]] = set()
    for cp_i in range(1, cp_count):
        entry = cp[cp_i]
        if not isinstance(entry, tuple):
            continue
        if entry[0] == _TAG_CLASS:
            cname = _resolve_utf8(cp, entry[1])
            if cname:
                cp_class_refs.add(cname)
        elif entry[0] in (_TAG_METHODREF, _TAG_INTERFACE_METHODREF, _TAG_FIELDREF):
            owner_entry = cp[entry[1]] if 0 < entry[1] < cp_count else None
            nat_entry = cp[entry[2]] if 0 < entry[2] < cp_count else None
            if (
                isinstance(owner_entry, tuple)
                and owner_entry[0] == _TAG_CLASS
                and isinstance(nat_entry, tuple)
                and nat_entry[0] == _TAG_NAME_AND_TYPE
            ):
                owner = _resolve_utf8(cp, owner_entry[1]) or ""
                member_name = _resolve_utf8(cp, nat_entry[1]) or ""
                member_desc = _resolve_utf8(cp, nat_entry[2]) or ""
                if entry[0] == _TAG_FIELDREF:
                    cp_field_refs.add((owner, member_name, member_desc))
                else:
                    cp_method_refs[cp_i] = (owner, member_name, member_desc)

    _access_flags = reader.read_u2()
    this_class_idx = reader.read_u2()
    _super_class_idx = reader.read_u2()
    java_name = _resolve_class_name(cp, this_class_idx) or "Unknown"

    interfaces_count = reader.read_u2()
    for _ in range(interfaces_count):
        reader.read_u2()

    fields_count = reader.read_u2()
    for _ in range(fields_count):
        reader.read_u2()
        reader.read_u2()
        reader.read_u2()
        attr_count = reader.read_u2()
        for _ in range(attr_count):
            reader.read_u2()
            attr_len = reader.read_u4()
            reader.read_bytes(attr_len)

    methods_count = reader.read_u2()
    js_interface_methods: list[dict[str, Any]] = []
    insecure_invocations: list[dict[str, Any]] = []
    for _ in range(methods_count):
        m_flags = reader.read_u2()
        m_name = _resolve_utf8(cp, reader.read_u2()) or ""
        m_desc = _resolve_utf8(cp, reader.read_u2()) or ""
        attr_count = reader.read_u2()
        annotations: list[str] = []
        code_bytes: bytes | None = None
        for _ in range(attr_count):
            attr_name = _resolve_utf8(cp, reader.read_u2())
            attr_len = reader.read_u4()
            attr_bytes = reader.read_bytes(attr_len)
            if attr_name in ("RuntimeVisibleAnnotations", "RuntimeInvisibleAnnotations"):
                try:
                    annotations.extend(_parse_runtime_annotations(attr_bytes, cp))
                except ClassParseError:
                    pass
            elif attr_name == "Code":
                code_bytes = attr_bytes

        if "Landroid/webkit/JavascriptInterface;" in annotations:
            js_interface_methods.append({
                "name": m_name,
                "descriptor": m_desc,
                "is_public": bool(m_flags & ACC_PUBLIC),
                "is_static": bool(m_flags & ACC_STATIC),
                "annotations": sorted(set(annotations)),
            })

        if code_bytes is not None:
            for owner, ref_name, ref_desc, const_arg in _scan_code_bool_int_invocations(code_bytes, cp_method_refs):
                if owner == "android/webkit/WebSettings" and ref_name in (
                    "setAllowFileAccessFromFileURLs",
                    "setAllowUniversalAccessFromFileURLs",
                ):
                    if const_arg == 1:
                        insecure_invocations.append({
                            "method": m_name,
                            "target": f"{owner}.{ref_name}{ref_desc}",
                            "kind": "webview_file_access",
                        })
                elif owner == "android/webkit/WebSettings" and ref_name == "setMixedContentMode":
                    if const_arg == 0:
                        insecure_invocations.append({
                            "method": m_name,
                            "target": f"{owner}.{ref_name}{ref_desc}",
                            "kind": "webview_mixed_content",
                        })
                elif owner == "android/webkit/SslErrorHandler" and ref_name == "proceed":
                    insecure_invocations.append({
                        "method": m_name,
                        "target": f"{owner}.{ref_name}{ref_desc}",
                        "kind": "ssl_error_proceed",
                    })

    return {
        "java_name": java_name,
        "javascript_interface_methods": js_interface_methods,
        "insecure_invocations": insecure_invocations,
        "class_refs": sorted(cp_class_refs),
        "method_refs": sorted({f"{o}.{n}{d}" for o, n, d in cp_method_refs.values()}),
        "field_refs": sorted({f"{o}.{n}{d}" for o, n, d in cp_field_refs}),
    }


def javap_available() -> bool:
    """Return True if JDK `javap` is found on PATH."""
    return shutil.which("javap") is not None


def run_javap_fallback(
    class_bytes: bytes,
    *,
    known_classes: set[str] | None = None,
) -> dict[str, Any] | None:
    """Optional JDK `javap -public` fallback if available on PATH."""
    javap_bin = shutil.which("javap")
    if not javap_bin:
        return None

    with tempfile.TemporaryDirectory(prefix="aar2uts-javap-") as tmpdir:
        cls_path = Path(tmpdir) / "InputClass.class"
        cls_path.write_bytes(class_bytes)
        proc = subprocess.run(
            [javap_bin, "-public", str(cls_path)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15,
        )
    if proc.returncode != 0 or not proc.stdout.strip():
        return None

    lines = [line.rstrip() for line in proc.stdout.splitlines() if line.strip()]
    header = next((line for line in lines if "class " in line or "interface " in line), "")
    is_interface = " interface " in f" {header} "
    is_abstract = " abstract " in f" {header} "
    is_public = "public " in header
    name_match = re.search(r"(?:class|interface|enum)\s+([A-Za-z0-9_.$]+)", header)
    java_name = name_match.group(1) if name_match else "Unknown"
    kind = "interface" if is_interface else ("abstract_class" if is_abstract else "class")
    pkg, _, simple = java_name.rpartition(".")

    methods: list[dict[str, Any]] = []
    for line in lines:
        m = _JAVAP_METHOD_RE.match(line)
        if not m:
            continue
        is_static = bool(m.group(1))
        ret_java = m.group(2)
        m_name = m.group(3)
        raw_params = [p.strip() for p in m.group(4).split(",") if p.strip()]
        ret_desc = _java_source_type_to_descriptor(ret_java)
        params: list[dict[str, str]] = []
        param_descs: list[str] = []
        for idx, p_java in enumerate(raw_params):
            p_desc = _java_source_type_to_descriptor(p_java)
            param_descs.append(p_desc)
            params.append({
                "name": f"arg{idx}",
                "descriptor": p_desc,
                "java_type": p_java,
                "uts_type": jvm_type_to_uts(p_desc, known_classes=known_classes),
            })
        methods.append({
            "name": m_name,
            "descriptor": f"({''.join(param_descs)}){ret_desc}",
            "is_static": is_static,
            "is_varargs": False,
            "return_descriptor": ret_desc,
            "return_java_type": ret_java,
            "return_uts_type": jvm_type_to_uts(ret_desc, known_classes=known_classes),
            "params": params,
        })

    cb_reasons = _callback_reasons(java_name, kind, is_public)
    return {
        "java_name": java_name,
        "simple_name": simple,
        "package": pkg,
        "kind": kind,
        "is_public": is_public,
        "is_synthetic": False,
        "is_callback_candidate": bool(cb_reasons),
        "callback_reasons": cb_reasons,
        "super_class": None,
        "interfaces": [],
        "major_version": None,
        "minor_version": None,
        "constructors": [],
        "methods": methods,
        "parser_engine": "javap_fallback",
    }
