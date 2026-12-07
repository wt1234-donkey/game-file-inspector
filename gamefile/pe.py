"""Bounded, read-only Portable Executable metadata and resource parsing."""

from __future__ import annotations

import math
import struct
from pathlib import Path

MAX_PE = 64 * 1024 * 1024
RESOURCE_TYPES = {1: "CURSOR", 2: "BITMAP", 3: "ICON", 4: "MENU", 5: "DIALOG", 6: "STRING", 7: "FONTDIR", 8: "FONT", 9: "ACCELERATOR", 10: "RCDATA", 11: "MESSAGETABLE", 12: "GROUP_CURSOR", 14: "GROUP_ICON", 16: "VERSION", 24: "MANIFEST"}


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    return round(-sum((n / len(data)) * math.log2(n / len(data)) for n in counts if n), 3)


def inspect_pe(path: str | Path) -> dict:
    """Read PE sections and standard Win32 resources; never load or execute the EXE."""
    path = Path(path)
    if path.stat().st_size > MAX_PE:
        return {"error": "PE detailed analysis limited to 64 MiB", "resource_entries": []}
    data = path.read_bytes()

    def u16(off: int) -> int:
        if off < 0 or off + 2 > len(data):
            raise ValueError("Truncated PE structure")
        return struct.unpack_from("<H", data, off)[0]

    def u32(off: int) -> int:
        if off < 0 or off + 4 > len(data):
            raise ValueError("Truncated PE structure")
        return struct.unpack_from("<I", data, off)[0]

    if data[:2] != b"MZ" or len(data) < 64:
        raise ValueError("Not an MZ executable")
    pe = u32(0x3c)
    if pe > len(data) - 24 or data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("No valid PE header")
    count, stamp, opt_size = u16(pe + 6), u32(pe + 8), u16(pe + 20)
    if count > 96 or opt_size > 4096:
        raise ValueError("Unsupported PE header size")
    opt = pe + 24
    table = opt + opt_size
    if table + count * 40 > len(data):
        raise ValueError("Truncated section table")
    magic = u16(opt)
    if magic not in (0x10b, 0x20b):
        raise ValueError("Unsupported PE optional header")
    directory_start, number_offset = (opt + 112, opt + 108) if magic == 0x20b else (opt + 96, opt + 92)
    directory_count = u32(number_offset) if number_offset + 4 <= table else 0
    sections = []
    file_end = table + count * 40
    for index in range(count):
        off = table + index * 40
        name = data[off:off + 8].split(b"\0", 1)[0].decode("ascii", "replace")
        virtual_size, rva, raw_size, raw_offset = struct.unpack_from("<IIII", data, off + 8)
        available = max(0, min(raw_size, len(data) - raw_offset)) if raw_offset else 0
        if raw_size and raw_offset:
            file_end = max(file_end, min(len(data), raw_offset + raw_size))
        sections.append({"name": name, "rva": rva, "virtual_size": virtual_size, "offset": raw_offset, "raw_size": raw_size, "available": available, "entropy": _entropy(data[raw_offset:raw_offset + min(available, 65536)]) if available else 0.0})

    def rva_offset(rva: int, size: int = 1) -> int | None:
        for section in sections:
            start = section["rva"]
            delta = rva - start
            if 0 <= delta and size <= section["available"] - delta:
                return section["offset"] + delta
        return None

    resource_rva = resource_size = 0
    if directory_count > 2 and directory_start + 24 <= table:
        resource_rva, resource_size = struct.unpack_from("<II", data, directory_start + 16)
    entries = []
    warnings = []
    base = rva_offset(resource_rva) if resource_rva else None

    def rel_offset(relative: int, size: int) -> int | None:
        if base is None or relative < 0 or relative + size > resource_size:
            return None
        off = rva_offset(resource_rva + relative, size)
        return off

    def identifier(value: int) -> str | int:
        if not value & 0x80000000:
            return value
        off = rel_offset(value & 0x7fffffff, 2)
        if off is None:
            return "[invalid name]"
        chars = u16(off)
        if chars > 256:
            return "[oversized name]"
        full = rel_offset((value & 0x7fffffff) + 2, chars * 2)
        return data[full:full + chars * 2].decode("utf-16-le", "replace") if full is not None else "[invalid name]"

    visited = set()

    def walk(relative: int, names: list, depth: int) -> None:
        if depth > 3 or relative in visited or len(entries) >= 2000:
            return
        visited.add(relative)
        off = rel_offset(relative, 16)
        if off is None:
            warnings.append("Resource directory points outside its bounds")
            return
        count_here = u16(off + 12) + u16(off + 14)
        if count_here > 2000 or rel_offset(relative + 16, count_here * 8) is None:
            warnings.append("Invalid resource directory entries")
            return
        for i in range(count_here):
            name_raw, target = struct.unpack_from("<II", data, off + 16 + i * 8)
            route = names + [identifier(name_raw)]
            if target & 0x80000000:
                walk(target & 0x7fffffff, route, depth + 1)
            else:
                leaf = rel_offset(target, 16)
                if leaf is None:
                    continue
                data_rva, size, codepage = struct.unpack_from("<III", data, leaf)
                raw = rva_offset(data_rva, size) if size <= MAX_PE else None
                kind = route[0] if route else None
                result = {"type": RESOURCE_TYPES.get(kind, kind) if isinstance(kind, int) else kind, "name": route[1] if len(route) > 1 else None, "language": route[2] if len(route) > 2 else None, "size": size, "offset": raw, "codepage": codepage}
                if kind == 6 and raw is not None:
                    pos = raw
                    strings = []
                    for slot in range(16):
                        if pos + 2 > raw + size:
                            break
                        length = u16(pos)
                        pos += 2
                        if pos + length * 2 > raw + size:
                            break
                        if length:
                            number = ((route[1] - 1) * 16 + slot) if len(route) > 1 and isinstance(route[1], int) else slot
                            strings.append({"id": number, "text": data[pos:pos + length * 2].decode("utf-16-le", "replace")})
                        pos += length * 2
                    result["strings"] = strings
                entries.append(result)
                if len(entries) >= 2000:
                    warnings.append("Resource list limited to 2000 entries")
                    return

    if base is not None:
        walk(0, [], 0)
    elif resource_rva:
        warnings.append("Resource directory could not be mapped to file bytes")
    return {"machine": hex(u16(pe + 4)), "timestamp_unix": stamp, "entry_point_rva": hex(u32(opt + 16)), "sections": sections, "overlay_offset": file_end if file_end < len(data) else None, "overlay_size": len(data) - file_end, "resource_entries": entries, "warnings": warnings}
