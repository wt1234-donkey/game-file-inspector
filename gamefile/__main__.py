"""CLI: python -m gamefile --help"""

import argparse
import json
import sys
from pathlib import Path

from .core import MAX_PREVIEW, export_text, inspect_directory, inspect_file, list_entries, recover_mojibake, scan_strings


def main(argv=None):
    parser = argparse.ArgumentParser(description="Read-only game file inspector and encoding recovery")
    sub = parser.add_subparsers(dest="command", required=True)
    inspect = sub.add_parser("inspect", help="identify and show bounded metadata")
    inspect.add_argument("path", type=Path)
    inspect.add_argument("--language", choices=("auto", "ja", "zh"), default="auto")
    scan = sub.add_parser("scan", help="inventory a game directory (read only)")
    scan.add_argument("path", type=Path)
    scan.add_argument("--language", choices=("auto", "ja", "zh"), default="auto")
    scan.add_argument("--limit", type=int, default=100)
    listing = sub.add_parser("list", help="list ZIP or TAR members")
    listing.add_argument("path", type=Path)
    strings = sub.add_parser("strings", help="scan printable runs with byte offsets")
    strings.add_argument("path", type=Path)
    strings.add_argument("--language", choices=("auto", "ja", "zh"), default="auto")
    strings.add_argument("--min-chars", type=int, default=6)
    strings.add_argument("--max-results", type=int, default=200)
    dec = sub.add_parser("decode", help="decode to a NEW UTF-8 file")
    dec.add_argument("path", type=Path)
    dec.add_argument("-o", "--output", type=Path, required=True)
    dec.add_argument("--encoding", default="auto", help="e.g. cp932, gb18030, utf-8")
    dec.add_argument("--language", choices=("auto", "ja", "zh"), default="auto")
    dec.add_argument("--member", help="ZIP/TAR member name (max 8 MiB)")
    repair = sub.add_parser("repair", help="reverse a reversible wrong-decoding step")
    repair.add_argument("path", type=Path)
    repair.add_argument("-o", "--output", type=Path, required=True)
    repair.add_argument("--input-encoding", default="utf-8")
    repair.add_argument("--wrong-encoding", default="cp1252")
    repair.add_argument("--actual-encoding", default="utf-8")
    args = parser.parse_args(argv)
    try:
        if args.command == "inspect":
            result = inspect_file(args.path, args.language)
        elif args.command == "scan":
            result = inspect_directory(args.path, args.language, args.limit)
        elif args.command == "list":
            result = list_entries(args.path)
        elif args.command == "strings":
            with args.path.open("rb") as stream:
                data = stream.read(MAX_PREVIEW)
            result = {"sample_bytes": len(data), "truncated": args.path.stat().st_size > len(data), "strings": scan_strings(data, args.min_chars, args.language, args.max_results)}
        elif args.command == "decode":
            result = export_text(args.path, args.output, args.encoding, args.language, args.member)
        else:
            if args.path.resolve() == args.output.resolve():
                raise ValueError("Output must differ from source")
            original = args.path.read_text(encoding=args.input_encoding, errors="strict")
            result_text = recover_mojibake(original, args.wrong_encoding, args.actual_encoding)
            args.output.write_text(result_text, encoding="utf-8")
            result = {"output": str(args.output), "characters": len(result_text)}
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except (OSError, ValueError, UnicodeError, LookupError, EOFError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
