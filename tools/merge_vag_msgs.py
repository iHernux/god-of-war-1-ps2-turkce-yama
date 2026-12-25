#!/usr/bin/env python3
"""Merge translated in-game voice subtitles from vag_subs_tr.json into msgs_tr_utf8.txt & CP1254."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import validate_msgs_tr  # noqa: E402


def merge_and_encode(
    orig_msgs_path: Path,
    base_tr_utf8_path: Path,
    subs_json_path: Path,
    out_utf8_path: Path,
    out_cp1254_path: Path,
) -> tuple[int, int, int]:
    """Append sorted *4000*+ entries from subs_json_path to base_tr_utf8_path, validate, and encode CP1254."""
    base_text = base_tr_utf8_path.read_text(encoding="utf-8").replace("\r\n", "\n").rstrip("\n")
    subs_data = json.loads(subs_json_path.read_text(encoding="utf-8"))
    entries = sorted(subs_data.get("entries", []), key=lambda e: int(e["msg_id"]))

    chunks = [base_text]
    for entry in entries:
        msg_id = int(entry["msg_id"])
        pages = entry["tr_pages"]
        if not pages:
            raise ValueError(f"Entry *{msg_id}* has empty tr_pages")
        rendered_pages = []
        for page_lines in pages:
            if not page_lines:
                raise ValueError(f"Entry *{msg_id}* has empty page in tr_pages")
            rendered_pages.append("\n".join(line.rstrip() for line in page_lines))
        body = "\n----\n".join(rendered_pages)
        chunks.append(f"*{msg_id}*\n{body}")

    merged_utf8 = "\n".join(chunks) + "\n"
    out_utf8_path.parent.mkdir(parents=True, exist_ok=True)
    out_utf8_path.write_text(merged_utf8, encoding="utf-8")

    validate_msgs_tr.validate_and_encode(orig_msgs_path, out_utf8_path, out_cp1254_path)

    total_ids = len(validate_msgs_tr.parse_entries(merged_utf8))
    parsed_lines = validate_msgs_tr.count_native_parsed_lines(merged_utf8)
    cp1254_bytes = out_cp1254_path.stat().st_size
    return total_ids, parsed_lines, cp1254_bytes


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parent.parent
    default_unpacked = repo_root / "work" / "wad_unpacked"
    parser = argparse.ArgumentParser(description="Merge VAG voice subtitles into R_PERM msgs_en.txt")
    parser.add_argument("--orig-msgs", default=str(default_unpacked / "msgs_en.txt"))
    parser.add_argument("--base-utf8", default=str(repo_root / "translations" / "msgs_tr_base_utf8.txt"))
    parser.add_argument("--subs", default=str(repo_root / "subtitles" / "vag_subs_tr.json"))
    parser.add_argument("--out-utf8", default=str(default_unpacked / "msgs_tr_utf8.txt"))
    parser.add_argument("--out-cp1254", default=str(default_unpacked / "msgs_tr_cp1254.txt"))
    args = parser.parse_args(argv)

    total_ids, parsed_lines, cp1254_bytes = merge_and_encode(
        Path(args.orig_msgs),
        Path(args.base_utf8),
        Path(args.subs),
        Path(args.out_utf8),
        Path(args.out_cp1254),
    )
    print(f"MERGED: total_ids={total_ids}/640, parsed_lines={parsed_lines}/1600, cp1254_bytes={cp1254_bytes:,}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
