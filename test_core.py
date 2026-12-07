import io
import tempfile
import unittest
import zipfile
from pathlib import Path

from gamefile.core import decode_bytes, export_text, inspect_directory, inspect_file, list_entries, read_member, recover_mojibake, scan_strings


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


if __name__ == "__main__":
    unittest.main()
