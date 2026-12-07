import io
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from gamefile.core import decode_bytes, export_text, inspect_directory, inspect_file, list_entries, read_member, recover_mojibake, scan_file_strings, scan_strings
from gamefile.pe import inspect_pe
from gamefile.afs import read_index


class CoreTests(unittest.TestCase):
    def test_japanese_text_and_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "scenario.ks"
            target = Path(tmp) / "scenario_utf8.txt"
            source.write_bytes("こんにちは、世界。\nまた明日。".encode("cp932"))
            self.assertEqual(decode_bytes(source.read_bytes(), language="ja")["encoding"], "cp932")
            self.assertEqual(inspect_file(source)["format"], "Text or game script")
            export_text(source, target, "cp932")
            self.assertIn("世界", target.read_text(encoding="utf-8"))
            self.assertEqual(source.read_bytes(), "こんにちは、世界。\nまた明日。".encode("cp932"))

    def test_utf16_and_mojibake(self):
        self.assertEqual(decode_bytes("会話の続き".encode("utf-16"))["text"], "会話の続き")
        text = "你好，世界"
        broken = text.encode("utf-8").decode("latin-1")
        self.assertEqual(recover_mojibake(broken, "latin-1", "utf-8"), text)
        with self.assertRaises(UnicodeError):
            recover_mojibake("�", "latin-1", "utf-8")

    def test_zip_member_read_without_extracting(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "data.zip"
            with zipfile.ZipFile(archive, "w") as stream:
                stream.writestr("dialog/start.txt", "始めましょう。".encode("cp932"))
                stream.writestr("../escape.txt", b"not written to disk")
            self.assertEqual(len(list_entries(archive)), 2)
            self.assertEqual(decode_bytes(read_member(archive, "dialog/start.txt"), "cp932")["text"], "始めましょう。")
            self.assertFalse((Path(tmp).parent / "escape.txt").exists())

    def test_unknown_hxp_and_string_clue(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "EGA_010.HXP"
            path.write_bytes(b"\x01\x00\xff\x00" + "長い会話の台詞です。".encode("cp932") + b"\0")
            report = inspect_file(path)
            self.assertEqual(report["capability"], "preview")
            self.assertIn("not verified", report["format"])
            self.assertTrue(scan_strings(path.read_bytes(), language="ja"))

    def test_directory_limit_and_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.ks").write_bytes("会話を続ける".encode("cp932"))
            (root / "b.ks").write_bytes(b"hello")
            report = inspect_directory(root, "ja", limit=1)
            self.assertTrue(report["truncated"])
            self.assertEqual(report["scanned"], 1)

    def test_pe_resource_string_and_section_scan(self):
        # Minimal PE with a real RT_STRING tree and an appended overlay.
        blob = bytearray(0x440)
        blob[:2] = b"MZ"
        struct.pack_into("<I", blob, 0x3c, 0x80)
        blob[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<HHI", blob, 0x84, 0x14c, 1, 12345)
        struct.pack_into("<H", blob, 0x94, 0xe0)
        struct.pack_into("<H", blob, 0x98, 0x10b)
        struct.pack_into("<I", blob, 0x98 + 92, 16)
        struct.pack_into("<II", blob, 0x98 + 96 + 16, 0x1000, 0x100)
        struct.pack_into("<8sIIII", blob, 0x178, b".rsrc\0\0\0", 0x200, 0x1000, 0x200, 0x200)
        for relative, key, target in ((0, 6, 0x80000018), (0x18, 9, 0x80000030), (0x30, 0x411, 0x48)):
            struct.pack_into("<H", blob, 0x200 + relative + 14, 1)
            struct.pack_into("<II", blob, 0x200 + relative + 16, key, target)
        text = "测试对话".encode("utf-16-le")
        payload = struct.pack("<H", 4) + text + b"\0\0" * 15
        struct.pack_into("<III", blob, 0x248, 0x1058, len(payload), 0)
        blob[0x258:0x258 + len(payload)] = payload
        blob[0x400:0x40c] = b"OVERLAY-TEST"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.exe"
            path.write_bytes(blob)
            report = inspect_pe(path)
            self.assertEqual(report["overlay_offset"], 0x400)
            self.assertEqual(report["resource_entries"][0]["strings"], [{"id": 128, "text": "测试对话"}])
            self.assertEqual(inspect_file(path)["details"]["resource_entries"][0]["type"], "STRING")
            scanned = scan_file_strings(path, min_chars=7, section="[overlay]")
            self.assertIn("OVERLAY-TEST", [x["text"] for x in scanned["strings"]])
            self.assertTrue(scan_strings("Window Label".encode("utf-16-le"), min_chars=6))

    def test_afs_named_member_and_bounds(self):
        blob = bytearray(256)
        blob[:4] = b"AFS\0"
        struct.pack_into("<I", blob, 4, 1)
        struct.pack_into("<II", blob, 8, 64, 11)
        struct.pack_into("<II", blob, 16, 128, 48)
        blob[64:75] = b"OggSsample!"
        blob[128:136] = b"BGM01.ADX"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bgmpc.afs"
            path.write_bytes(blob)
            info = read_index(path)
            self.assertEqual(info["count"], 1)
            self.assertEqual(info["entries"][0]["signature_type"], "Ogg audio")
            self.assertEqual(read_index(path, start=1)["entries"], [])
            self.assertEqual(read_member(path, "0:BGM01.ADX"), b"OggSsample!")
            self.assertEqual(inspect_file(path)["format"], "CRI AFS resource archive")
            with self.assertRaises(ValueError):
                read_member(path, "1")
            struct.pack_into("<I", blob, 8, 9999)
            path.write_bytes(blob)
            with self.assertRaises(ValueError):
                read_index(path)


if __name__ == "__main__":
    unittest.main()
