"""AndroidManifest.xml parser supporting text XML and binary AXML string fallback."""

from __future__ import annotations

import re
import struct
from typing import Any
import xml.etree.ElementTree as ET

ANDROID_NS = "http://schemas.android.com/apk/res/android"
_ANDROID_PREFIX = f"{{{ANDROID_NS}}}"

_RES_XML_TYPE = 0x0003
_RES_STRING_POOL_TYPE = 0x0001
_RES_XML_RESOURCE_MAP_TYPE = 0x0180
_RES_XML_START_ELEMENT_TYPE = 0x0102
_UTF8_FLAG = 0x0100

_TYPE_STRING = 0x03
_TYPE_INT_DEC = 0x10
_TYPE_INT_HEX = 0x11
_TYPE_INT_BOOLEAN = 0x12

_COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")
_AXML_RES_IDS = {
    0x01010003: "name",
    0x01010010: "exported",
    0x0101020C: "minSdkVersion",
    0x01010270: "targetSdkVersion",
}

_PERMISSION_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*\.permission\.[A-Za-z0-9_]+")
_PACKAGE_RE = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z0-9_]+)+$")


def _empty_manifest(*, present: bool = True, fmt: str = "unknown") -> dict[str, Any]:
    return {
        "present": present,
        "format": fmt,
        "package": None,
        "min_sdk_version": None,
        "target_sdk_version": None,
        "permissions": [],
        "services": [],
        "receivers": [],
        "_all_components": [],
        "warnings": [],
    }


def _get_attr(elem: ET.Element, name: str) -> str | None:
    for key in (f"{_ANDROID_PREFIX}{name}", f"android:{name}", name):
        value = elem.attrib.get(key)
        if value is not None:
            return value
    return None


def _parse_int_or_none(value: str | None) -> int | str | None:
    if value is None:
        return None
    stripped = value.strip()
    if not stripped:
        return None
    if re.fullmatch(r"[+-]?\d+", stripped):
        return int(stripped)
    return stripped


def _parse_bool_or_none(value: str | None) -> bool | None:
    if value is None:
        return None
    low = value.strip().lower()
    if low == "true":
        return True
    if low == "false":
        return False
    return None


def _resolve_component_name(raw_name: str | None, package: str | None) -> str | None:
    if raw_name is None:
        return None
    name = raw_name.strip()
    if not name:
        return None
    if name.startswith(".") and package:
        return f"{package}{name}"
    if "." not in name and package:
        return f"{package}.{name}"
    return name


def _collect_intent_actions(component_elem: ET.Element) -> list[str]:
    actions: list[str] = []
    for intent in component_elem.findall("intent-filter"):
        for action in intent.findall("action"):
            act_name = _get_attr(action, "name")
            if act_name and act_name not in actions:
                actions.append(act_name)
    return actions


def _parse_text_xml(text: str) -> dict[str, Any]:
    root = ET.fromstring(text)
    if root.tag.split("}")[-1] != "manifest":
        raise ValueError(f"Expected <manifest> root element, got <{root.tag}>.")

    result = _empty_manifest(present=True, fmt="xml")
    package = root.attrib.get("package") or _get_attr(root, "package")
    result["package"] = package.strip() if isinstance(package, str) and package.strip() else None

    uses_sdk = root.find("uses-sdk")
    if uses_sdk is not None:
        result["min_sdk_version"] = _parse_int_or_none(_get_attr(uses_sdk, "minSdkVersion"))
        result["target_sdk_version"] = _parse_int_or_none(_get_attr(uses_sdk, "targetSdkVersion"))

    permissions: list[str] = []
    for tag_name in ("uses-permission", "uses-permission-sdk-23"):
        for elem in root.findall(tag_name):
            perm = _get_attr(elem, "name")
            if perm:
                perm = perm.strip()
                if perm and perm not in permissions:
                    permissions.append(perm)
    result["permissions"] = permissions

    app = root.find("application")
    if app is not None:
        all_components: list[dict[str, Any]] = []
        by_tag: dict[str, list[dict[str, Any]]] = {tag: [] for tag in _COMPONENT_TAGS}
        for comp in list(app):
            comp_tag = comp.tag.split("}")[-1]
            if comp_tag not in _COMPONENT_TAGS:
                continue
            resolved = _resolve_component_name(_get_attr(comp, "name"), result["package"])
            if not resolved:
                continue
            comp_obj = {
                "name": resolved,
                "exported": _parse_bool_or_none(_get_attr(comp, "exported")),
                "permission": _get_attr(comp, "permission"),
                "actions": _collect_intent_actions(comp),
            }
            by_tag[comp_tag].append(comp_obj)
            all_components.append({"type": comp_tag, **comp_obj})
        result["services"] = by_tag["service"]
        result["receivers"] = by_tag["receiver"]
        result["_all_components"] = all_components

    return result


def _read_utf8_len(data: bytes, pos: int) -> tuple[int, int]:
    first = data[pos]
    pos += 1
    if first & 0x80:
        if pos >= len(data):
            return 0, pos
        second = data[pos]
        pos += 1
        return ((first & 0x7F) << 8) | second, pos
    return first, pos


def _read_utf16_len(data: bytes, pos: int) -> tuple[int, int]:
    if pos + 2 > len(data):
        return 0, len(data)
    first = struct.unpack_from("<H", data, pos)[0]
    pos += 2
    if first & 0x8000:
        if pos + 2 > len(data):
            return 0, len(data)
        second = struct.unpack_from("<H", data, pos)[0]
        pos += 2
        return ((first & 0x7FFF) << 16) | second, pos
    return first, pos


def _decode_string_pool(data: bytes, pool_offset: int) -> tuple[list[str], int]:
    if pool_offset + 28 > len(data):
        raise ValueError("Truncated AXML string pool header.")
    chunk_type, header_size, chunk_size = struct.unpack_from("<HHI", data, pool_offset)
    if chunk_type != _RES_STRING_POOL_TYPE:
        raise ValueError(f"Expected AXML string pool chunk 0x0001, got 0x{chunk_type:04x}.")
    if chunk_size < 28 or pool_offset + chunk_size > len(data):
        chunk_end = len(data)
    else:
        chunk_end = pool_offset + chunk_size

    string_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from(
        "<IIIII", data, pool_offset + 8
    )
    offsets_base = pool_offset + header_size
    if offsets_base + string_count * 4 > chunk_end:
        raise ValueError("AXML string offset table exceeds chunk bounds.")

    is_utf8 = bool(flags & _UTF8_FLAG)
    strings_base = pool_offset + strings_start
    strings: list[str] = []
    for index in range(string_count):
        rel = struct.unpack_from("<I", data, offsets_base + index * 4)[0]
        pos = strings_base + rel
        if pos >= chunk_end:
            strings.append("")
            continue
        if is_utf8:
            _char_len, pos = _read_utf8_len(data, pos)
            byte_len, pos = _read_utf8_len(data, pos)
            end = min(pos + byte_len, chunk_end)
            strings.append(data[pos:end].decode("utf-8", errors="replace"))
        else:
            char_len, pos = _read_utf16_len(data, pos)
            end = min(pos + char_len * 2, chunk_end)
            strings.append(data[pos:end].decode("utf-16-le", errors="replace"))
    return strings, chunk_end


def _axml_string(strings: list[str], idx: int) -> str | None:
    if idx == 0xFFFFFFFF or idx < 0 or idx >= len(strings):
        return None
    return strings[idx]


def _extract_printable_strings(data: bytes) -> list[str]:
    ascii_tokens = [
        m.group(0).decode("ascii", errors="ignore")
        for m in re.finditer(rb"[A-Za-z0-9_.:/\-]{4,}", data)
    ]
    utf16_tokens: list[str] = []
    for m in re.finditer(rb"(?:[A-Za-z0-9_.:/\-]\x00){4,}", data):
        utf16_tokens.append(m.group(0).decode("utf-16-le", errors="ignore"))
    seen: list[str] = []
    for token in ascii_tokens + utf16_tokens:
        if token not in seen:
            seen.append(token)
    return seen


def _populate_from_strings_fallback(result: dict[str, Any], strings: list[str]) -> None:
    permissions: list[str] = []
    for item in strings:
        for match in _PERMISSION_RE.findall(item):
            if match not in permissions:
                permissions.append(match)
    result["permissions"] = permissions

    if result["package"] is None:
        for item in strings:
            if _PACKAGE_RE.match(item) and not item.startswith(("android.", "http.", "schemas.")):
                result["package"] = item
                break


def _parse_axml(data: bytes) -> dict[str, Any]:
    result = _empty_manifest(present=True, fmt="axml")
    if len(data) < 8:
        result["format"] = "axml_fallback"
        result["warnings"].append("Binary AXML header is truncated; used printable string fallback.")
        _populate_from_strings_fallback(result, _extract_printable_strings(data))
        return result

    _chunk_type, header_size, _file_size = struct.unpack_from("<HHI", data, 0)
    if header_size < 8 or header_size >= len(data):
        result["format"] = "axml_fallback"
        result["warnings"].append("Invalid binary AXML header size; used printable string fallback.")
        _populate_from_strings_fallback(result, _extract_printable_strings(data))
        return result

    try:
        strings, cursor = _decode_string_pool(data, header_size)
    except ValueError as exc:
        result["format"] = "axml_fallback"
        result["warnings"].append(f"{exc} Used printable string fallback.")
        _populate_from_strings_fallback(result, _extract_printable_strings(data))
        return result

    permissions: list[str] = []
    services: list[dict[str, Any]] = []
    receivers: list[dict[str, Any]] = []
    all_components: list[dict[str, Any]] = []
    resource_map: list[int] = []
    in_application = False
    current_component: dict[str, Any] | None = None
    in_intent_filter = False
    truncated_chunk = False

    while cursor + 8 <= len(data):
        c_type, c_header, c_size = struct.unpack_from("<HHI", data, cursor)
        if c_size < 8 or cursor + c_size > len(data):
            truncated_chunk = True
            break

        if c_type == _RES_XML_RESOURCE_MAP_TYPE:
            if c_header <= c_size:
                count = (c_size - c_header) // 4
                if count > 0:
                    resource_map = list(struct.unpack_from(f"<{count}I", data, cursor + c_header))
        elif c_type == _RES_XML_START_ELEMENT_TYPE and cursor + 36 <= cursor + c_size:
            name_idx = struct.unpack_from("<I", data, cursor + 20)[0]
            attr_start, attr_size, attr_count = struct.unpack_from("<HHH", data, cursor + 24)
            elem_name = (_axml_string(strings, name_idx) or "").split(":")[-1]
            attrs: dict[str, str] = {}
            attr_base = cursor + 16 + attr_start
            if attr_size >= 20:
                for idx in range(attr_count):
                    apos = attr_base + idx * attr_size
                    if apos + 20 > cursor + c_size:
                        truncated_chunk = True
                        break
                    _ns, a_name_idx, raw_val_idx, _t_size, _res0, data_type, data_val = struct.unpack_from(
                        "<IIIHBBi", data, apos
                    )
                    a_name = _axml_string(strings, a_name_idx)
                    if not a_name and 0 <= a_name_idx < len(resource_map):
                        a_name = _AXML_RES_IDS.get(resource_map[a_name_idx])
                    if not a_name:
                        continue
                    raw_val = _axml_string(strings, raw_val_idx)
                    if raw_val is not None:
                        attrs[a_name] = raw_val
                    elif data_type == _TYPE_STRING:
                        str_val = _axml_string(strings, data_val)
                        if str_val is not None:
                            attrs[a_name] = str_val
                    elif data_type in (_TYPE_INT_DEC, _TYPE_INT_HEX):
                        attrs[a_name] = str(data_val)
                    elif data_type == _TYPE_INT_BOOLEAN:
                        attrs[a_name] = "true" if data_val != 0 else "false"

            if elem_name == "manifest":
                if "package" in attrs and attrs["package"].strip():
                    result["package"] = attrs["package"].strip()
            elif elem_name == "uses-sdk":
                if "minSdkVersion" in attrs:
                    result["min_sdk_version"] = _parse_int_or_none(attrs["minSdkVersion"])
                if "targetSdkVersion" in attrs:
                    result["target_sdk_version"] = _parse_int_or_none(attrs["targetSdkVersion"])
            elif elem_name in ("uses-permission", "uses-permission-sdk-23"):
                perm = attrs.get("name")
                if perm and perm.strip() and perm.strip() not in permissions:
                    permissions.append(perm.strip())
            elif elem_name == "application":
                in_application = True
            elif in_application and elem_name in _COMPONENT_TAGS:
                comp_name = _resolve_component_name(attrs.get("name"), result["package"])
                if comp_name:
                    comp_obj = {
                        "name": comp_name,
                        "exported": _parse_bool_or_none(attrs.get("exported")),
                        "permission": attrs.get("permission"),
                        "actions": [],
                    }
                    if elem_name == "service":
                        services.append(comp_obj)
                    elif elem_name == "receiver":
                        receivers.append(comp_obj)
                    all_components.append({"type": elem_name, **comp_obj})
                    current_component = all_components[-1]
            elif current_component is not None and elem_name == "intent-filter":
                in_intent_filter = True
            elif current_component is not None and in_intent_filter and elem_name == "action":
                act = attrs.get("name")
                if act and act not in current_component["actions"]:
                    current_component["actions"].append(act)
                    if current_component["type"] in ("service", "receiver"):
                        target_list = services if current_component["type"] == "service" else receivers
                        if target_list and act not in target_list[-1]["actions"]:
                            target_list[-1]["actions"].append(act)

        elif c_type == 0x0103 and cursor + 24 <= cursor + c_size:  # RES_XML_END_ELEMENT_TYPE
            name_idx = struct.unpack_from("<I", data, cursor + 20)[0]
            end_name = (_axml_string(strings, name_idx) or "").split(":")[-1]
            if end_name == "application":
                in_application = False
                current_component = None
            elif end_name in _COMPONENT_TAGS:
                current_component = None
                in_intent_filter = False
            elif end_name == "intent-filter":
                in_intent_filter = False

        cursor += c_size

    result["permissions"] = permissions
    result["services"] = services
    result["receivers"] = receivers
    result["_all_components"] = all_components
    if truncated_chunk:
        result["format"] = "axml_fallback"
        _populate_from_strings_fallback(result, strings)
        result["warnings"].append("Binary AXML chunk stream truncated; merged string-pool fallback.")
    else:
        result["warnings"].append(
            "Parsed compiled binary AXML manifest; resource references without resources.arsc may be raw."
        )
    return result


def _parse_manifest_internal(data: bytes | None) -> dict[str, Any]:
    """Parse AndroidManifest.xml bytes (text XML or binary AXML fallback)."""
    if data is None:
        return _empty_manifest(present=False, fmt="absent")
    if not data:
        empty = _empty_manifest(present=True, fmt="empty")
        empty["warnings"].append("AndroidManifest.xml is empty.")
        return empty

    # Binary Android XML chunk header starts with RES_XML_TYPE (0x0003 LE).
    if len(data) >= 4 and data[:2] == b"\x03\x00":
        return _parse_axml(data)

    # Decode text XML (UTF-8 / UTF-8-SIG / UTF-16).
    text: str | None = None
    for encoding in ("utf-8-sig", "utf-16", "utf-8"):
        try:
            candidate = data.decode(encoding)
        except UnicodeDecodeError:
            continue
        if "<" in candidate:
            text = candidate
            break

    if text is not None:
        try:
            return _parse_text_xml(text)
        except (ET.ParseError, ValueError) as exc:
            fallback = _empty_manifest(present=True, fmt="xml_fallback")
            fallback["warnings"].append(f"XML parse error ({exc}); used string fallback.")
            _populate_from_strings_fallback(fallback, _extract_printable_strings(data))
            return fallback

    fallback = _empty_manifest(present=True, fmt="unknown_fallback")
    fallback["warnings"].append("Unrecognized AndroidManifest.xml encoding; used printable string fallback.")
    _populate_from_strings_fallback(fallback, _extract_printable_strings(data))
    return fallback


def parse_android_manifest(data: bytes | None) -> dict[str, Any]:
    """Parse AndroidManifest.xml bytes (text XML or binary AXML fallback)."""
    parsed = _parse_manifest_internal(data)
    parsed.pop("_all_components", None)
    return parsed


def parse_manifest_for_upgrade(data: bytes | None) -> dict[str, Any]:
    """Parse AndroidManifest.xml including all exported=true components for upgrade diffing."""
    parsed = _parse_manifest_internal(data)
    all_components = parsed.pop("_all_components", [])
    exported_components = sorted(
        (
            {
                "type": comp["type"],
                "name": comp["name"],
                "permission": comp.get("permission"),
                "actions": list(comp.get("actions", [])),
            }
            for comp in all_components
            if comp.get("exported") is True
        ),
        key=lambda item: (item["type"], item["name"]),
    )
    parsed["all_components"] = all_components
    parsed["exported_components"] = exported_components
    return parsed
