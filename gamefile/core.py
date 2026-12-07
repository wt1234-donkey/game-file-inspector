"""Bounded, read-only identification and decoding. No game engine decryption."""

from __future__ import annotations

import codecs
import gzip
import hashlib
import io
import json
import re
import struct
import tarfile
import zipfile
from pathlib import Path

MAX_PREVIEW = 2 * 1024 * 1024
MAX_MEMBER = 8 * 1024 * 1024
MAX_ENTRIES = 2000
ENCODINGS = ("utf-8", "cp932", "gb18030", "big5", "euc_jp", "utf-16-le", "utf-16-be")
TEXT_EXT = {".txt", ".csv", ".tsv", ".json", ".xml", ".yaml", ".yml", ".ini", ".cfg", ".log", ".ks", ".tjs", ".rpy", ".lua", ".py", ".srt", ".ass", ".vtt", ".html", ".htm", ".md", ".po", ".sjson"}
MAGIC = (
    (b"XP3\r\n", "KiriKiri XP3 resource package", "identify"),
    (b"RPA-3.0", "Ren'Py RPA archive", "identify"),
    (b"RPA-2.0", "Ren'Py RPA archive", "identify"),
    (b"UnityFS", "Unity asset bundle", "identify"),
    (b"UnityRaw", "Unity asset bundle", "identify"),
    (b"OggS", "Ogg audio", "metadata"),
    (b"\x89PNG\r\n\x1a\n", "PNG image", "metadata"),
    (b"\xff\xd8\xff", "JPEG image", "metadata"),
    (b"RIFF", "RIFF audio/video", "metadata"),
    (b"MZ", "Windows executable (PE/DOS)", "metadata"),
    (b"PK\x03\x04", "ZIP archive", "archive"),
    (b"\x1f\x8b", "GZIP stream", "archive"),
    (b"%PDF-", "PDF document", "metadata"),
)


def _quality(text: str, language: str) -> float:
    if not text:
        return -1e9
    length = len(text)
    bad = sum(ord(c) < 32 and c not in "\r\n\t\f" for c in text)
    private = sum(0xE000 <= ord(c) <= 0xF8FF for c in text)
    replacement = text.count("\ufffd")
    japanese = sum("\u3040" <= c <= "\u30ff" for c in text)
    han = sum("\u3400" <= c <= "\u9fff" for c in text)
    latin = sum(c.isalpha() and ord(c) < 128 for c in text)
    readable = sum(c.isprintable() or c in "\r\n\t" for c in text)
    # Reward script evidence without requiring CJK (ASCII-only text is valid).
    bonus = (japanese * (3 if language == "ja" else 1) + han * (2 if language == "zh" else 0.6) + latin * .25) / length
    return (readable - 9 * bad - 4 * private - 12 * replacement) / length + bonus


def decode_bytes(data: bytes, encoding: str = "auto", language: str = "auto") -> dict:
    """Return decoded text and ranked strict candidates; never silently replace bytes."""
    if encoding != "auto":
        text = data.decode(encoding, errors="strict")
        return {"text": text, "encoding": encoding, "candidates": [{"encoding": encoding, "score": round(_quality(text, language), 3)}]}
    if not data:
        return {"text": "", "encoding": "utf-8", "candidates": []}
    for marker, name in ((codecs.BOM_UTF8, "utf-8-sig"), (codecs.BOM_UTF32_LE, "utf-32"), (codecs.BOM_UTF32_BE, "utf-32"), (codecs.BOM_UTF16_LE, "utf-16"), (codecs.BOM_UTF16_BE, "utf-16")):
        if data.startswith(marker):
            text = data.decode(name, errors="strict")
            return {"text": text, "encoding": name, "candidates": [{"encoding": name, "score": round(_quality(text, language), 3)}]}
    # NUL distribution points to UTF-16 without BOM; arbitrary binary is not decoded as UTF-16.
    nul_even = data[::2].count(0) / max(1, len(data[::2]))
    nul_odd = data[1::2].count(0) / max(1, len(data[1::2]))
    utf16 = "utf-16-le" if nul_odd > .25 and nul_even < .05 else "utf-16-be" if nul_even > .25 and nul_odd < .05 else None
    options = list(ENCODINGS[:5])
    if utf16 and len(data) % 2 == 0:
        options.insert(0, utf16)
    ranked = []
    for name in options:
        try:
            value = data.decode(name, errors="strict")
        except UnicodeError:
            continue
        score = _quality(value, language)
        if name == "utf-8":
            score += .35
        if name == utf16:
            score += 1.5
        if name == "cp932" and language == "ja":
            score += .25
        if name == "gb18030" and language == "zh":
            score += .25
        ranked.append((round(score, 3), name, value))
    ranked.sort(reverse=True)
    if not ranked:
        raise UnicodeError("No candidate decoded without loss; choose an encoding or scan strings")
    return {"text": ranked[0][2], "encoding": ranked[0][1], "candidates": [{"encoding": name, "score": score} for score, name, _ in ranked]}


def recover_mojibake(text: str, wrong_encoding: str = "cp1252", actual_encoding: str = "utf-8") -> str:
    """Reverse a *reversible* wrong decode: text.encode(wrong).decode(actual)."""
    return text.encode(wrong_encoding, errors="strict").decode(actual_encoding, errors="strict")


def scan_strings(data: bytes, min_chars: int = 6, language: str = "auto", max_results: int = 200) -> list[dict]:
    """Find byte runs with offsets; include multibyte Japanese and Chinese strings."""
    if not 3 <= min_chars <= 100:
        raise ValueError("min_chars must be 3..100")
    found = []
    # Split at binary controls (NUL is also separator); decode each bounded run.
    for match in re.finditer(rb"[^\x00-\x08\x0b-\x1f\x7f]{3,}", data):
        chunk = match.group()[:8192]
        try:
            result = decode_bytes(chunk, language=language)
        except UnicodeError:
            continue
        value = result["text"].strip()
        if len(value) >= min_chars and sum(c.isprintable() for c in value) / len(value) >= .95:
            found.append({"offset": match.start(), "encoding": result["encoding"], "text": value[:500]})
            if len(found) == max_results:
                break
    return found


def _zip_entries(path: Path) -> list[dict]:
    with zipfile.ZipFile(path) as archive:
        return [{"name": item.filename, "size": item.file_size, "packed": item.compress_size, "encrypted": bool(item.flag_bits & 1), "directory": item.is_dir()} for item in archive.infolist()[:MAX_ENTRIES]]


def _tar_entries(path: Path) -> list[dict]:
    with tarfile.open(path, "r:*") as archive:
        entries = []
        for item in archive:
            entries.append({"name": item.name, "size": item.size, "directory": item.isdir(), "link": item.issym() or item.islnk()})
            if len(entries) >= MAX_ENTRIES:
                break
        return entries


def list_entries(path: str | Path) -> list[dict]:
    path = Path(path)
    if zipfile.is_zipfile(path):
        return _zip_entries(path)
    if tarfile.is_tarfile(path):
        return _tar_entries(path)
    raise ValueError("Archive listing supports ZIP and TAR (including compressed TAR) only")


def read_member(path: str | Path, name: str) -> bytes:
    """Read one small regular member into memory. Never extract paths onto disk."""
    path = Path(path)
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as archive:
            item = archive.getinfo(name)
            if item.is_dir() or item.flag_bits & 1:
                raise ValueError("Directory or encrypted member")
            if item.file_size > MAX_MEMBER or (item.compress_size and item.file_size > 200 * item.compress_size):
                raise ValueError("Member exceeds size or compression ratio limit")
            with archive.open(item) as stream:
                return stream.read(MAX_MEMBER + 1)[:MAX_MEMBER]
    if tarfile.is_tarfile(path):
        with tarfile.open(path, "r:*") as archive:
            item = archive.getmember(name)
            if not item.isfile() or item.size > MAX_MEMBER:
                raise ValueError("Not a regular member or too large")
            with archive.extractfile(item) as stream:
                return stream.read(MAX_MEMBER + 1)[:MAX_MEMBER]
    raise ValueError("Not a supported archive")


def inspect_file(path: str | Path, language: str = "auto") -> dict:
    path = Path(path)
    if not path.is_file():
        raise ValueError("Choose a regular file")
    size = path.stat().st_size
    with path.open("rb") as stream:
        head = stream.read(MAX_PREVIEW)
    kind, capability = "Unknown binary or text", "preview"
    for marker, label, level in MAGIC:
        if head.startswith(marker):
            kind, capability = label, level
            break
    if head.startswith(b"RPA-") and kind.startswith("Unknown"):
        kind, capability = "Ren'Py archive (unrecognized version)", "identify"
    if path.suffix.lower() == ".rpyc":
        kind, capability = "Ren'Py compiled script", "identify"
    if path.suffix.lower() in {".hxp", ".arc", ".pak", ".dat"} and kind.startswith("Unknown"):
        kind = f"Unrecognized game package ({path.suffix.lower()}); signature not verified"
    if path.suffix.lower() in TEXT_EXT and kind.startswith("Unknown"):
        kind, capability = "Text or game script", "decode"
    if zipfile.is_zipfile(path):
        kind, capability = "ZIP-compatible archive", "archive"
    elif head.startswith(b"ustar", 257):
        kind, capability = "TAR archive", "archive"
    details = {}
    if kind == "PNG image" and len(head) >= 24:
        details = dict(zip(("width", "height"), struct.unpack(">II", head[16:24])))
    if kind == "RIFF audio/video" and len(head) >= 12:
        details = {"form": head[8:12].decode("ascii", "replace")}
    if kind == "Windows executable (PE/DOS)" and len(head) >= 64:
        offset = struct.unpack_from("<I", head, 0x3c)[0]
        if offset + 24 <= len(head) and head[offset:offset+4] == b"PE\0\0":
            machine, sections, timestamp = struct.unpack_from("<HHI", head, offset + 4)
            details = {"pe_machine": hex(machine), "sections": sections, "timestamp_unix": timestamp}
    if kind == "Ogg audio":
        details = {"codec_hint": "Vorbis" if b"vorbis" in head[:4096] else "Opus" if b"OpusHead" in head[:4096] else "unknown"}
    if kind == "GZIP stream":
        details = {"note": "GZIP compressed stream; decompressed text requires explicit decode"}
    if capability == "archive":
        try:
            details["entries"] = list_entries(path)
            details["entries_truncated"] = len(details["entries"]) == MAX_ENTRIES
        except (OSError, ValueError, zipfile.BadZipFile, tarfile.TarError) as exc:
            details["archive_error"] = str(exc)
    sample = head[:65536]
    likely_text = capability == "decode" or (not b"\0" in sample and sum(c < 9 or 13 < c < 32 for c in sample) < max(2, len(sample) // 100))
    if likely_text and sample and capability not in {"archive", "metadata"}:
        try:
            guess = decode_bytes(sample, language=language)
            details["encoding_candidates"] = guess["candidates"]
            details["text_preview"] = guess["text"][:1500]
        except UnicodeError:
            pass
    return {"path": str(path), "name": path.name, "size": size, "sample_bytes": len(head), "sample_sha256": hashlib.sha256(head).hexdigest(), "format": kind, "capability": capability, "details": details, "truncated": size > len(head)}


def inspect_directory(root: str | Path, language: str = "auto", limit: int = 100) -> dict:
    """Inventory game files recursively, with a cap and no symlink traversal."""
    import os

    root = Path(root)
    if not root.is_dir() or root.is_symlink():
        raise ValueError("Choose a regular directory")
    if not 1 <= limit <= 1000:
        raise ValueError("limit must be 1..1000")
    files, errors, extensions = [], [], {}
    count = 0
    truncated = False
    for folder, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not (Path(folder) / d).is_symlink())
        for name in sorted(names):
            candidate = Path(folder) / name
            if candidate.is_symlink() or not candidate.is_file():
                continue
            if count >= limit:
                truncated = True
                break
            count += 1
            try:
                info = inspect_file(candidate, language)
                files.append({"path": str(candidate.relative_to(root)), "size": info["size"], "format": info["format"], "capability": info["capability"]})
                ext = candidate.suffix.lower() or "[no extension]"
                extensions[ext] = extensions.get(ext, 0) + 1
            except (OSError, ValueError, zipfile.BadZipFile, tarfile.TarError) as exc:
                errors.append({"path": str(candidate.relative_to(root)), "error": str(exc)})
        if truncated:
            break
    return {"root": str(root), "scanned": count, "truncated": truncated, "extensions": extensions, "files": files, "errors": errors}


def export_text(source: str | Path, target: str | Path, encoding: str = "auto", language: str = "auto", member: str | None = None) -> dict:
    source, target = Path(source), Path(target)
    if source.resolve() == target.resolve():
        raise ValueError("Output must differ from source")
    if member:
        raw = read_member(source, member)
    else:
        # A full source file may exceed a sample; do not silently export only a preview.
        if source.stat().st_size > 64 * 1024 * 1024:
            raise ValueError("Text export limited to 64 MiB")
        raw = source.read_bytes()
    result = decode_bytes(raw, encoding=encoding, language=language)
    target.write_text(result["text"], encoding="utf-8", newline="")
    return {"encoding": result["encoding"], "bytes": len(raw), "characters": len(result["text"]), "output": str(target)}
