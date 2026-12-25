#!/usr/bin/env python3
"""Update only R_PERM.WAD in-place inside a patched God of War (USA) [TR].iso without touching .PSS files."""

from __future__ import annotations

import argparse
import os
import struct
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import gow_iso_tool  # noqa: E402

SECTOR_SIZE = gow_iso_tool.SECTOR_SIZE
CHUNK_SIZE = gow_iso_tool.CHUNK_SIZE


def align_up(value: int, align: int = SECTOR_SIZE) -> int:
    return ((value + align - 1) // align) * align


def _guard_target_iso_path(iso_path: Path) -> None:
    lowered = str(iso_path).lower()
    if "ps2_yedek" in lowered:
        raise ValueError(f"Refusing to modify backup ISO inside PS2_Yedek: {iso_path}")
    if iso_path.name.lower() == "god of war (usa).iso":
        raise ValueError(f"Refusing to modify unmodified source ISO {iso_path.name!r}")


def update_rperm_inplace(iso_path: Path, rperm_path: Path) -> dict[str, object]:
    """Write an updated R_PERM.WAD into a patched ISO's existing or adjacent PAK 0 slack and update TOC."""
    iso_path = iso_path.resolve()
    _guard_target_iso_path(iso_path)
    if not iso_path.is_file():
        raise FileNotFoundError(f"Target ISO not found: {iso_path}")
    if not rperm_path.is_file():
        raise FileNotFoundError(f"Patched R_PERM.WAD not found: {rperm_path}")

    new_bytes = rperm_path.read_bytes()
    new_size = len(new_bytes)
    new_alloc = align_up(new_size)
    new_sectors = new_alloc // SECTOR_SIZE
    new_sha = gow_iso_tool.sha256_bytes(new_bytes)

    iso_size = iso_path.stat().st_size
    with iso_path.open("rb") as fh:
        layout, toc_file, toc_bytes, entries, _sys_file, _sys_bytes = gow_iso_tool._load_core_metadata(fh, iso_size)
        rperm_matches = gow_iso_tool._toc_lookup(entries).get("R_PERM.WAD", [])
        if len(rperm_matches) != 1:
            raise KeyError(f"Expected 1 R_PERM.WAD entry in GODOFWAR.TOC, found {len(rperm_matches)}")
        rperm_entry = rperm_matches[0]
        if rperm_entry.pak != 0:
            raise ValueError(f"Expected R_PERM.WAD in PAK 0, found pak={rperm_entry.pak}")

        pak0 = gow_iso_tool._pak_for_index(layout, 0)
        pak0_total_sectors = pak0.size // SECTOR_SIZE
        pak0_entries = sorted((e for e in entries if e.pak == 0), key=lambda e: (e.sector, e.index))
        pos = next(i for i, e in enumerate(pak0_entries) if e.index == rperm_entry.index)

        prev_end_sector = (
            pak0_entries[pos - 1].sector + (pak0_entries[pos - 1].allocated_bytes // SECTOR_SIZE)
            if pos > 0
            else 0
        )
        next_start_sector = pak0_entries[pos + 1].sector if (pos + 1) < len(pak0_entries) else pak0_total_sectors
        if rperm_entry.sector < prev_end_sector or (
            rperm_entry.sector + (rperm_entry.allocated_bytes // SECTOR_SIZE) > next_start_sector
        ):
            raise ValueError(
                f"Existing R_PERM.WAD TOC span overlaps neighbor "
                f"(prev_end={prev_end_sector}, cur={rperm_entry.sector}, next={next_start_sector})"
            )

        if rperm_entry.sector + new_sectors <= next_start_sector:
            target_sector = rperm_entry.sector
        elif prev_end_sector + new_sectors <= next_start_sector:
            target_sector = prev_end_sector
        else:
            avail = max(0, (next_start_sector - prev_end_sector) * SECTOR_SIZE)
            raise RuntimeError(
                f"Insufficient slack around R_PERM.WAD ({new_alloc:,} B needed, {avail:,} B available "
                f"in sectors {prev_end_sector}..{next_start_sector})"
            )

        for other in pak0_entries:
            if other.index == rperm_entry.index:
                continue
            other_end = other.sector + (other.allocated_bytes // SECTOR_SIZE)
            if not (target_sector + new_sectors <= other.sector or target_sector >= other_end):
                raise AssertionError(f"Target extent overlaps {other.name} ({other.sector}..{other_end})")

        target_iso_off = pak0.single_iso_offset(target_sector * SECTOR_SIZE, new_alloc)
        if target_sector == rperm_entry.sector:
            wipe_alloc = max(new_alloc, rperm_entry.allocated_bytes)
        else:
            wipe_alloc = new_alloc
        toc_iso_off = toc_file.single_iso_offset(0, toc_file.size)

    toc_buf = bytearray(toc_bytes)
    struct.pack_into("<II", toc_buf, rperm_entry.toc_entry_offset + 16, new_size, target_sector)
    patched_toc_bytes = bytes(toc_buf)
    patched_toc_sha = gow_iso_tool.sha256_bytes(patched_toc_bytes)

    with iso_path.open("r+b") as rw:
        rw.seek(target_iso_off)
        rw.write(new_bytes)
        pad_len = wipe_alloc - new_size
        if pad_len > 0:
            zero_chunk = b"\x00" * min(pad_len, CHUNK_SIZE)
            left = pad_len
            while left > 0:
                step = min(left, len(zero_chunk))
                rw.write(zero_chunk[:step])
                left -= step
        rw.seek(toc_iso_off)
        rw.write(patched_toc_bytes)
        rw.flush()
        os.fsync(rw.fileno())

        # Read-back verification
        actual_sha = gow_iso_tool.sha256_iso_range(rw, [(target_iso_off, new_size)])
        if actual_sha != new_sha:
            raise IOError(f"Read-back SHA-256 mismatch for R_PERM.WAD: expected {new_sha}, got {actual_sha}")
        if pad_len > 0:
            rw.seek(target_iso_off + new_size)
            left = pad_len
            while left > 0:
                chunk = rw.read(min(left, CHUNK_SIZE))
                if any(chunk):
                    raise IOError("Non-zero padding detected after updated R_PERM.WAD")
                left -= len(chunk)
        verify_toc = gow_iso_tool.read_exact_at(rw, toc_iso_off, len(patched_toc_bytes))
        if gow_iso_tool.sha256_bytes(verify_toc) != patched_toc_sha:
            raise IOError("Read-back SHA-256 mismatch for GODOFWAR.TOC")
        verified_entries = gow_iso_tool._toc_lookup(gow_iso_tool.parse_toc(verify_toc)).get("R_PERM.WAD", [])
        if len(verified_entries) != 1 or verified_entries[0].size != new_size or verified_entries[0].sector != target_sector:
            raise IOError("Verified TOC record for R_PERM.WAD does not match expected size/sector")

    return {
        "iso_path": str(iso_path),
        "orig_size": rperm_entry.size,
        "new_size": new_size,
        "orig_sector": rperm_entry.sector,
        "target_sector": target_sector,
        "target_iso_offset": target_iso_off,
        "rperm_sha256": new_sha,
        "toc_sha256": patched_toc_sha,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Update R_PERM.WAD in-place inside GoW1 [TR].iso")
    parser.add_argument("--iso", required=True, help="Path to patched God of War (USA) [TR].iso")
    parser.add_argument("--rperm", required=True, help="Path to updated R_PERM.WAD")
    args = parser.parse_args(argv)

    report = update_rperm_inplace(Path(args.iso), Path(args.rperm))
    print(
        f"Updated R_PERM.WAD in-place: {report['orig_size']:,} -> {report['new_size']:,} B "
        f"(sector {report['orig_sector']} -> {report['target_sector']}, "
        f"sha256={report['rperm_sha256']})",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
