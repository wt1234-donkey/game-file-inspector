"""CLI: python -m gamefile --help"""

import argparse
import json
import sys
from pathlib import Path

from .core import export_text, inspect_directory, inspect_file, list_entries, recover_mojibake, scan_file_strings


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
    listing = sub.add_parser("list", help="list AFS, ZIP or TAR members")
    listing.add_argument("path", type=Path)
    listing.add_argument("--start", type=int, default=0, help="AFS zero-based entry offset")
    listing.add_argument("--limit", type=int, default=200, help="AFS entries per page (up to 5000)")
    strings = sub.add_parser("strings", help="scan printable runs with byte offsets")
    strings.add_argument("path", type=Path)
    strings.add_argument("--language", choices=("auto", "ja", "zh"), default="auto")
    strings.add_argument("--min-chars", type=int, default=6)
    strings.add_argument("--max-results", type=int, default=200)
    strings.add_argument("--section", help="PE section name (e.g. .rsrc, Sdata) or [overlay]")
    dec = sub.add_parser("decode", help="decode to a NEW UTF-8 file")
    dec.add_argument("path", type=Path)
    dec.add_argument("-o", "--output", type=Path, required=True)
    dec.add_argument("--encoding", default="auto", help="e.g. cp932, gb18030, utf-8")
    dec.add_argument("--language", choices=("auto", "ja", "zh"), default="auto")
    dec.add_argument("--member", help="ZIP/TAR member name or AFS numeric index (max 8 MiB)")
    extract = sub.add_parser("extract", help="copy one AFS/ZIP/TAR member to a NEW file")
    extract.add_argument("path", type=Path)
    extract.add_argument("--member", required=True)
    extract.add_argument("-o", "--output", type=Path, required=True)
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
            with args.path.open("rb") as stream:
                is_afs = stream.read(4) == b"AFS\0"
            if is_afs:
                from .afs import read_index
                result = read_index(args.path, args.limit, args.start)
            else:
                if args.start:
                    raise ValueError("--start is supported for AFS archives only")
                result = list_entries(args.path)
        elif args.command == "strings":
            result = scan_file_strings(args.path, args.min_chars, args.language, args.max_results, args.section)
        elif args.command == "decode":
            result = export_text(args.path, args.output, args.encoding, args.language, args.member)
        elif args.command == "extract":
            from .core import read_member
            if args.path.resolve() == args.output.resolve() or args.output.exists():
                raise ValueError("Output must be a new file different from source")
            raw = read_member(args.path, args.member)
            with args.output.open("xb") as stream:
                stream.write(raw)
            result = {"output": str(args.output), "bytes": len(raw)}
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
