#!/usr/bin/env python3
"""Validate Turkish msgs_en.txt translation against original invariants and emit Windows-1254 binary."""

from __future__ import annotations

import re
import sys
from collections import Counter
from pathlib import Path

ALLOWED_HIGH_BYTES = {
    0xC2, 0xC7, 0xD0, 0xD6, 0xDC, 0xDD, 0xDE,
    0xE2, 0xE7, 0xF0, 0xF6, 0xFC, 0xFD, 0xFE,
}
ENTRY_RE = re.compile(r"\*(\d+)\*\n(.*?)(?=\n\*\d+\*\n|\Z)", flags=re.S)
TAG_RE = re.compile(r"\[[^\]]+\]")

NATIVE_MAX_IDS = 635
NATIVE_MAX_PARSED_LINES = 1595
CUSTOM_ID_MIN = 4000
CUSTOM_ID_MAX = 65535
CUSTOM_MAX_LINES_PER_PAGE = 3
CUSTOM_MAX_CHARS_PER_LINE = 52


def parse_entries(text: str) -> list[tuple[str, str]]:
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    entries = ENTRY_RE.findall(text)
    if not entries:
        raise ValueError("No *ID* entries found")
    return entries


def count_native_parsed_lines(normalized_text: str) -> int:
    """Count tokens stored into SCUS_973.99's 1600-entry line-pointer array (strtok '\r\n')."""
    return sum(
        1
        for ln in normalized_text.splitlines()
        if ln and not ln.startswith("//") and not (ln.startswith("*") and ln.endswith("*"))
    )


def _validate_custom_entry(eid_num: int, tr_body: str) -> None:
    if not tr_body.strip():
        raise ValueError(f"Custom entry *{eid_num}* must not be empty")
    raw_lines = tr_body.splitlines()
    if any(not ln.strip() for ln in raw_lines):
        raise ValueError(f"Custom entry *{eid_num}* contains blank line")

    pages: list[list[str]] = [[]]
    for ln in raw_lines:
        if ln.strip() == "----":
            pages.append([])
        else:
            pages[-1].append(ln)

    for page_idx, page_lines in enumerate(pages, start=1):
        if not (1 <= len(page_lines) <= CUSTOM_MAX_LINES_PER_PAGE):
            raise ValueError(
                f"Custom entry *{eid_num}* page {page_idx} has {len(page_lines)} lines (allowed 1..{CUSTOM_MAX_LINES_PER_PAGE})"
            )
        for line in page_lines:
            visible = TAG_RE.sub("", line)
            if len(visible) > CUSTOM_MAX_CHARS_PER_LINE:
                raise ValueError(
                    f"Custom entry *{eid_num}* page {page_idx} line too long ({len(visible)} > {CUSTOM_MAX_CHARS_PER_LINE}): {line!r}"
                )


def validate_and_encode(
    orig_path: Path,
    tr_utf8_path: Path,
    out_cp1254_path: Path,
    *,
    max_ids: int = NATIVE_MAX_IDS,
    max_parsed_lines: int = NATIVE_MAX_PARSED_LINES,
) -> None:
    orig_raw = orig_path.read_bytes()
    has_trailing_nul = orig_raw.endswith(b"\x00")
    orig_text = orig_raw.rstrip(b"\x00").decode("cp1252")
    tr_text = tr_utf8_path.read_text(encoding="utf-8")

    if "\r" in tr_text:
        raise ValueError("CRLF/CR line endings not allowed in msgs_tr_utf8.txt")
    if "\x00" in tr_text:
        raise ValueError("Unexpected NUL byte in msgs_tr_utf8.txt")

    orig_entries = parse_entries(orig_text)
    tr_entries = parse_entries(tr_text)

    if len(tr_entries) < len(orig_entries):
        raise ValueError(f"Entry count mismatch: orig={len(orig_entries)} > tr={len(tr_entries)}")

    orig_ids = [eid for eid, _ in orig_entries]
    base_tr_entries = tr_entries[: len(orig_entries)]
    extra_tr_entries = tr_entries[len(orig_entries) :]

    tr_base_ids = [eid for eid, _ in base_tr_entries]
    if orig_ids != tr_base_ids:
        for i, (o, t) in enumerate(zip(orig_ids, tr_base_ids)):
            if o != t:
                raise ValueError(f"ID mismatch at index {i}: orig=*{o}* tr=*{t}*")

    for eid, (orig_body, tr_body) in zip(orig_ids, zip((b for _, b in orig_entries), (b for _, b in base_tr_entries))):
        orig_tags = Counter(TAG_RE.findall(orig_body))
        tr_tags = Counter(TAG_RE.findall(tr_body))
        if orig_tags != tr_tags:
            raise ValueError(f"Tag mismatch in *{eid}*: orig={dict(orig_tags)} tr={dict(tr_tags)}")

        orig_pages = sum(1 for ln in orig_body.splitlines() if ln.strip() == "----")
        tr_pages = sum(1 for ln in tr_body.splitlines() if ln.strip() == "----")
        if orig_pages != tr_pages:
            raise ValueError(f"Page divider '----' mismatch in *{eid}*: orig={orig_pages} tr={tr_pages}")

        eid_num = int(eid)
        orig_lines = orig_body.splitlines()
        tr_lines = tr_body.splitlines()
        if 700 <= eid_num <= 799 and len(orig_lines) >= 3:
            if len(tr_lines) < 3 or tr_lines[2].strip() != orig_lines[2].strip():
                raise ValueError(f"Internal move code changed in *{eid}*: {tr_lines[2:3]} != {orig_lines[2:3]}")
        if 801 <= eid_num <= 818 and len(orig_lines) >= 2:
            if len(tr_lines) < 2 or tr_lines[1].strip() != orig_lines[1].strip():
                raise ValueError(f"Save zone code changed in *{eid}*")
        if 900 <= eid_num <= 916 and len(orig_lines) >= 2:
            if len(tr_lines) < 2 or tr_lines[1].strip() != orig_lines[1].strip():
                raise ValueError(f"Extras code changed in *{eid}*")
        if 1001 <= eid_num <= 1019:
            has_star = any(ln.startswith("*") for ln in tr_lines)
            if not has_star:
                raise ValueError(f"Missing '*Yes' highlight marker in *{eid}*")

    seen_ids = {int(eid) for eid in orig_ids}
    prev_custom_id = CUSTOM_ID_MIN - 1
    for eid, tr_body in extra_tr_entries:
        eid_num = int(eid)
        if not (CUSTOM_ID_MIN <= eid_num <= CUSTOM_ID_MAX):
            raise ValueError(f"Custom entry ID *{eid}* out of range {CUSTOM_ID_MIN}..{CUSTOM_ID_MAX}")
        if eid_num <= prev_custom_id:
            raise ValueError(f"Custom entry IDs must be strictly ascending: *{eid}* after *{prev_custom_id}*")
        if eid_num in seen_ids:
            raise ValueError(f"Duplicate message ID *{eid}*")
        seen_ids.add(eid_num)
        prev_custom_id = eid_num
        _validate_custom_entry(eid_num, tr_body)

    # Strict cp1254 encode and check every high byte against our 14-glyph atlas
    tr_normalized = tr_text.rstrip("\n") + "\n"
    parsed_lines = count_native_parsed_lines(tr_normalized)
    if len(tr_entries) > max_ids:
        raise ValueError(f"Entry count {len(tr_entries)} exceeds native GoW1 cap {max_ids} (max 640)")
    if parsed_lines > max_parsed_lines:
        raise ValueError(f"Parsed line count {parsed_lines} exceeds native GoW1 cap {max_parsed_lines} (max 1600)")

    encoded = tr_normalized.encode("cp1254", errors="strict")
    bad_bytes = sorted({b for b in encoded if b >= 0x80 and b not in ALLOWED_HIGH_BYTES})
    if bad_bytes:
        raise ValueError(f"Unsupported Windows-1254 bytes outside 14-glyph atlas: {[hex(b) for b in bad_bytes]}")

    out_bytes = encoded + (b"\x00" if has_trailing_nul else b"")
    out_cp1254_path.write_bytes(out_bytes)

    tr_lines_all = [
        ln for ln in tr_normalized.splitlines()
        if ln and not ln.startswith("//") and not (ln.startswith("*") and ln.endswith("*")) and ln.strip() != "----"
    ]
    max_len = max(len(ln) for ln in tr_lines_all)
    high_used = sorted({b for b in encoded if b >= 0x80})
    print(
        f"Validated {len(tr_entries)} entries (+{len(extra_tr_entries)} custom), "
        f"parsed_lines={parsed_lines}/1600: orig={len(orig_raw):,} bytes -> tr={len(out_bytes):,} bytes, "
        f"max_line={max_len}, high_bytes={len(high_used)}/14"
    )


if __name__ == "__main__":
    base = Path(__file__).resolve().parent.parent / "work" / "wad_unpacked"
    orig_p = Path(sys.argv[1]) if len(sys.argv) > 1 else base / "msgs_en.txt"
    tr_p = Path(sys.argv[2]) if len(sys.argv) > 2 else base / "msgs_tr_utf8.txt"
    out_p = Path(sys.argv[3]) if len(sys.argv) > 3 else base / "msgs_tr_cp1254.txt"
    validate_and_encode(orig_p, tr_p, out_p)
