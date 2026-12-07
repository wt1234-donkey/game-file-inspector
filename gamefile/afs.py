"""Read-only CRI AFS index reader, including optional name tables."""

from __future__ import annotations

import struct
from pathlib import Path

MAX_AFS_ENTRIES = 100000


def read_index(path: str | Path, limit: int = 2000, start: int = 0) -> dict:
    path = Path(path)
    if not 0 <= start <= MAX_AFS_ENTRIES or not 1 <= limit <= 5000:
        raise ValueError("AFS start/limit out of range")
    size = path.stat().st_size
    with path.open("rb") as stream:
        header = stream.read(8)
        if len(header) < 8 or header[:4] != b"AFS\0":
            raise ValueError("Not an AFS archive")
        count = struct.unpack_from("<I", header, 4)[0]
        if count > MAX_AFS_ENTRIES or 16 + count * 8 > size:
            raise ValueError("Invalid AFS entry table")
        table = stream.read(count * 8 + 8)
        name_offset, name_size = struct.unpack_from("<II", table, count * 8)
        names = None
        if name_offset and name_size >= count * 48 and name_offset + count * 48 <= size:
            stream.seek(name_offset)
            names = stream.read(count * 48)
        entries = []
        for index in range(start, min(count, start + limit)):
            offset, length = struct.unpack_from("<II", table, index * 8)
            if offset < 8 + count * 8 or offset + length > size:
                raise ValueError(f"AFS member {index} points outside archive")
            raw_name = names[index * 48:index * 48 + 32].split(b"\0", 1)[0] if names else b""
            original_name = raw_name.decode("cp932", "replace") if raw_name else None
            stream.seek(offset)
            signature = stream.read(min(length, 32))
            kind = "Ogg audio" if signature.startswith(b"OggS") else "RIFF audio" if signature.startswith(b"RIFF") else "TIM2 texture" if b"\x7fTIM2" in signature[:16] else "unknown/proprietary"
            entries.append({"index": index, "name": f"{index}:{original_name}" if original_name else str(index), "original_name": original_name, "offset": offset, "size": length, "signature_type": kind})
    return {"count": count, "named": names is not None, "start": start, "entries": entries, "entries_truncated": count > start + len(entries)}


def read_entry(path: str | Path, selector: str, max_bytes: int = 8 * 1024 * 1024) -> bytes:
    """Select an AFS member by zero-based index or index:name, without extracting paths."""
    number = selector.split(":", 1)[0]
    if not number.isascii() or not number.isdecimal():
        raise ValueError("AFS member must begin with a zero-based numeric index")
    index = int(number)
    path = Path(path)
    size = path.stat().st_size
    with path.open("rb") as stream:
        header = stream.read(8)
        if len(header) < 8 or header[:4] != b"AFS\0":
            raise ValueError("Not an AFS archive")
        count = struct.unpack_from("<I", header, 4)[0]
        if count > MAX_AFS_ENTRIES or index >= count or 16 + 8 * count > size:
            raise ValueError("Invalid AFS member index")
        stream.seek(8 + index * 8)
        offset, length = struct.unpack("<II", stream.read(8))
        if offset < 8 + count * 8 or offset + length > size or length > max_bytes:
            raise ValueError("AFS member exceeds archive bounds or size limit")
        stream.seek(offset)
        return stream.read(length)
