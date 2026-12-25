#!/usr/bin/env python3
"""Read-only dual-layer PS2 ISO9660 inspector/extractor and non-destructive patcher for God of War (2005)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

SECTOR_SIZE = 2048
TOC_RECORD_SIZE = 24
PSS_MAGIC = b"\x00\x00\x01\xba"
CHUNK_SIZE = 8 * 1024 * 1024
PROGRESS_STEP = 500 * 1024 * 1024
MAX_DIR_DEPTH = 32


@dataclass(frozen=True)
class IsoFile:
    name: str
    extents: tuple[tuple[int, int], ...]

    @property
    def size(self) -> int:
        return sum(length for _, length in self.extents)

    def map_span(self, rel_offset: int, length: int) -> list[tuple[int, int]]:
        if rel_offset < 0 or length < 0 or rel_offset + length > self.size:
            raise ValueError(
                f"Span [{rel_offset}, {rel_offset + length}) out of bounds for {self.name} (size={self.size})"
            )
        if length == 0:
            return []
        spans: list[tuple[int, int]] = []
        cursor = 0
        remaining = length
        target = rel_offset
        for ext_off, ext_len in self.extents:
            ext_end = cursor + ext_len
            if target < ext_end and remaining > 0:
                in_ext = target - cursor
                take = min(remaining, ext_end - target)
                spans.append((ext_off + in_ext, take))
                target += take
                remaining -= take
            cursor = ext_end
            if remaining == 0:
                break
        return spans

    def single_iso_offset(self, rel_offset: int, length: int) -> int:
        spans = self.map_span(rel_offset, length)
        if not spans:
            raise ValueError(f"Empty span for {self.name}")
        for idx in range(len(spans) - 1):
            if spans[idx][0] + spans[idx][1] != spans[idx + 1][0]:
                raise ValueError(f"{self.name} span at {rel_offset} crosses non-contiguous ISO extents")
        return spans[0][0]


@dataclass(frozen=True)
class TocEntry:
    index: int
    name: str
    pak: int
    size: int
    sector: int

    @property
    def toc_entry_offset(self) -> int:
        return self.index * TOC_RECORD_SIZE

    @property
    def allocated_bytes(self) -> int:
        return ((self.size + SECTOR_SIZE - 1) // SECTOR_SIZE) * SECTOR_SIZE


@dataclass
class IsoLayout:
    iso_size: int
    layer0_sectors: int
    layer1_base: int | None
    files: dict[str, IsoFile]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_exact_at(fh: BinaryIO, offset: int, size: int) -> bytes:
    fh.seek(offset)
    data = fh.read(size)
    if len(data) != size:
        raise EOFError(f"Expected {size} bytes at offset {offset}, got {len(data)}")
    return data


def read_iso_file_bytes(fh: BinaryIO, iso_file: IsoFile, rel_offset: int = 0, length: int | None = None) -> bytes:
    total = iso_file.size if length is None else length
    chunks = [read_exact_at(fh, off, chunk_len) for off, chunk_len in iso_file.map_span(rel_offset, total)]
    return b"".join(chunks)


def sha256_iso_range(fh: BinaryIO, spans: list[tuple[int, int]]) -> str:
    digest = hashlib.sha256()
    for abs_off, length in spans:
        fh.seek(abs_off)
        left = length
        while left > 0:
            block = fh.read(min(left, CHUNK_SIZE))
            if not block:
                raise EOFError(f"Unexpected EOF while hashing ISO at offset {abs_off}")
            digest.update(block)
            left -= len(block)
    return digest.hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            block = fh.read(CHUNK_SIZE)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def _validate_entry_name(name: str) -> None:
    if not name or name in {".", ".."} or any(ch in name for ch in ("/", "\\", ":", "\x00")):
        raise ValueError(f"Invalid ISO9660 directory entry name: {name!r}")


def _walk_iso_directory(
    fh: BinaryIO,
    base_offset: int,
    dir_lba: int,
    dir_size: int,
    prefix: str,
    depth: int,
    extent_map: dict[str, list[tuple[int, int]]],
) -> None:
    if depth > MAX_DIR_DEPTH:
        raise ValueError(f"ISO9660 directory nesting exceeded {MAX_DIR_DEPTH} at {prefix!r}")
    data = read_exact_at(fh, base_offset + dir_lba * SECTOR_SIZE, dir_size)
    pos = 0
    while pos < len(data):
        rec_len = data[pos]
        if rec_len == 0:
            pos = ((pos // SECTOR_SIZE) + 1) * SECTOR_SIZE
            continue
        if pos + rec_len > len(data) or rec_len < 34:
            raise ValueError(f"Corrupt ISO9660 directory record at offset {pos} (rec_len={rec_len})")
        rec = data[pos : pos + rec_len]
        pos += rec_len

        extent_lba = struct.unpack_from("<I", rec, 2)[0]
        extent_len = struct.unpack_from("<I", rec, 10)[0]
        flags = rec[25]
        id_len = rec[32]
        if 33 + id_len > rec_len:
            raise ValueError("ISO9660 entry name length exceeds record length")
        raw_id = rec[33 : 33 + id_len]
        if raw_id in (b"\x00", b"\x01"):
            continue

        name = raw_id.decode("ascii", errors="replace").split(";", 1)[0].upper()
        _validate_entry_name(name)
        rel_path = f"{prefix}/{name}" if prefix else name
        if flags & 0x02:
            _walk_iso_directory(fh, base_offset, extent_lba, extent_len, rel_path, depth + 1, extent_map)
        else:
            abs_offset = base_offset + extent_lba * SECTOR_SIZE
            extent_map.setdefault(rel_path, []).append((abs_offset, extent_len))


def _is_valid_pvd(sector: bytes) -> bool:
    return len(sector) == SECTOR_SIZE and sector[0] == 1 and sector[1:6] == b"CD001"


def scan_iso(fh: BinaryIO, iso_size: int) -> IsoLayout:
    pvd0 = read_exact_at(fh, 16 * SECTOR_SIZE, SECTOR_SIZE)
    if not _is_valid_pvd(pvd0):
        raise ValueError("Layer 0 Primary Volume Descriptor (CD001) not found at sector 16")

    layer0_sectors = struct.unpack_from("<I", pvd0, 80)[0]
    layer0_map: dict[str, list[tuple[int, int]]] = {}

    root0 = pvd0[156:190]
    _walk_iso_directory(
        fh,
        0,
        struct.unpack_from("<I", root0, 2)[0],
        struct.unpack_from("<I", root0, 10)[0],
        "",
        0,
        layer0_map,
    )

    extent_map: dict[str, list[tuple[int, int]]] = dict(layer0_map)
    layer1_base: int | None = None
    if layer0_sectors >= 16 and (layer0_sectors + 1) * SECTOR_SIZE <= iso_size:
        candidate_base = (layer0_sectors - 16) * SECTOR_SIZE
        pvd1 = read_exact_at(fh, layer0_sectors * SECTOR_SIZE, SECTOR_SIZE)
        if _is_valid_pvd(pvd1):
            layer1_base = candidate_base
            layer1_map: dict[str, list[tuple[int, int]]] = {}
            root1 = pvd1[156:190]
            _walk_iso_directory(
                fh,
                candidate_base,
                struct.unpack_from("<I", root1, 2)[0],
                struct.unpack_from("<I", root1, 10)[0],
                "",
                0,
                layer1_map,
            )
            for name, exts in layer1_map.items():
                if name not in extent_map:
                    extent_map[name] = exts

    files = {name: IsoFile(name=name, extents=tuple(exts)) for name, exts in extent_map.items()}
    return IsoLayout(iso_size=iso_size, layer0_sectors=layer0_sectors, layer1_base=layer1_base, files=files)


def parse_toc(toc_bytes: bytes) -> list[TocEntry]:
    entries: list[TocEntry] = []
    count = len(toc_bytes) // TOC_RECORD_SIZE
    for idx in range(count):
        rec = toc_bytes[idx * TOC_RECORD_SIZE : (idx + 1) * TOC_RECORD_SIZE]
        if rec[0] == 0:
            break
        name = rec[0:12].split(b"\x00", 1)[0].decode("ascii", errors="strict")
        pak, size, sector = struct.unpack_from("<III", rec, 12)
        entries.append(TocEntry(index=idx, name=name, pak=pak, size=size, sector=sector))
    return entries


def _toc_lookup(entries: list[TocEntry]) -> dict[str, list[TocEntry]]:
    by_name: dict[str, list[TocEntry]] = {}
    for entry in entries:
        by_name.setdefault(entry.name.upper(), []).append(entry)
    return by_name


def _pak_for_index(layout: IsoLayout, pak: int) -> IsoFile:
    pak_name = f"PART{pak + 1}.PAK"
    if pak_name not in layout.files:
        raise KeyError(f"{pak_name} not found in ISO filesystem")
    return layout.files[pak_name]


def _load_core_metadata(fh: BinaryIO, iso_size: int) -> tuple[IsoLayout, IsoFile, bytes, list[TocEntry], IsoFile, bytes]:
    layout = scan_iso(fh, iso_size)
    if "SYSTEM.CNF" not in layout.files:
        raise KeyError("SYSTEM.CNF not found in ISO")
    if "GODOFWAR.TOC" not in layout.files:
        raise KeyError("GODOFWAR.TOC not found in ISO")
    sys_file = layout.files["SYSTEM.CNF"]
    toc_file = layout.files["GODOFWAR.TOC"]
    sys_bytes = read_iso_file_bytes(fh, sys_file)
    toc_bytes = read_iso_file_bytes(fh, toc_file)
    entries = parse_toc(toc_bytes)
    return layout, toc_file, toc_bytes, entries, sys_file, sys_bytes


def _is_cutscene_name(name: str) -> bool:
    upper = name.upper()
    return upper.endswith(".PSS") or upper.endswith(".PSW")


def cmd_inspect(args: argparse.Namespace) -> int:
    iso_path = Path(args.iso)
    iso_size = iso_path.stat().st_size
    with iso_path.open("rb") as fh:
        layout, toc_file, toc_bytes, entries, _, sys_bytes = _load_core_metadata(fh, iso_size)
        toc_by_name = _toc_lookup(entries)

        print(f"ISO: {iso_path} ({iso_size:,} bytes / {iso_size / (1024**3):.2f} GiB)")
        print(f"Layer 0 sectors: {layout.layer0_sectors} ({layout.layer0_sectors * SECTOR_SIZE:,} bytes)")
        if layout.layer1_base is not None:
            print(f"Layer 1: detected (base offset {layout.layer1_base:,} bytes)")
        else:
            print("Layer 1: not detected")
        print("SYSTEM.CNF:")
        for line in sys_bytes.decode("ascii", errors="replace").strip().splitlines():
            print(f"  {line}")
        print(
            f"GODOFWAR.TOC: offset={toc_file.single_iso_offset(0, toc_file.size):,} "
            f"size={toc_file.size:,} entries={len(entries)} sha256={sha256_bytes(toc_bytes)}"
        )
        for pak_name in ("PART1.PAK", "PART2.PAK"):
            if pak_name in layout.files:
                pf = layout.files[pak_name]
                ext_desc = ", ".join(f"{off:,} (+{ln:,})" for off, ln in pf.extents)
                print(f"{pak_name}: total={pf.size:,} bytes extents=[{ext_desc}]")
            else:
                print(f"{pak_name}: MISSING")

        print("Cutscene magic check:")
        for target in ("SEMO01.PSS", "SEMO01.PSW", "A01MP01.PSS", "A01MP01.PSW"):
            matches = toc_by_name.get(target, [])
            if not matches:
                print(f"  {target}: NOT IN TOC")
                continue
            entry = matches[0]
            pak_file = _pak_for_index(layout, entry.pak)
            rel_off = entry.sector * SECTOR_SIZE
            iso_off = pak_file.single_iso_offset(rel_off, entry.size)
            magic = read_iso_file_bytes(fh, pak_file, rel_off, min(4, entry.size))
            status = "OK" if magic == PSS_MAGIC else f"BAD({magic.hex()})"
            print(
                f"  {entry.name}: pak={entry.pak} sector={entry.sector} size={entry.size:,} "
                f"iso_offset={iso_off:,} magic={status}"
            )
    return 0


def cmd_extract(args: argparse.Namespace) -> int:
    iso_path = Path(args.iso)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    iso_size = iso_path.stat().st_size

    requested = [item.strip().upper() for item in args.files.split(",") if item.strip()]

    with iso_path.open("rb") as fh:
        layout, toc_file, toc_bytes, entries, sys_file, sys_bytes = _load_core_metadata(fh, iso_size)
        toc_by_name = _toc_lookup(entries)

        (out_dir / "SYSTEM.CNF").write_bytes(sys_bytes)
        (out_dir / "GODOFWAR.TOC").write_bytes(toc_bytes)
        total_written = len(sys_bytes) + len(toc_bytes)

        manifest_files: dict[str, dict[str, object]] = {}
        for req_name in requested:
            matches = toc_by_name.get(req_name)
            if not matches:
                raise KeyError(f"Requested TOC entry {req_name!r} not found in GODOFWAR.TOC")
            if len(matches) > 1:
                raise ValueError(f"Multiple TOC encounters ({len(matches)}) for {req_name!r} are not supported")
            entry = matches[0]
            pak_file = _pak_for_index(layout, entry.pak)
            rel_off = entry.sector * SECTOR_SIZE
            iso_off = pak_file.single_iso_offset(rel_off, entry.size)
            spans = pak_file.map_span(rel_off, entry.size)

            head = read_iso_file_bytes(fh, pak_file, rel_off, min(4, entry.size))
            if _is_cutscene_name(entry.name) and head != PSS_MAGIC:
                raise ValueError(
                    f"{entry.name} does not start with PS2 PSS magic 000001ba (got {head.hex()})"
                )

            out_file = out_dir / entry.name
            digest = hashlib.sha256()
            with out_file.open("wb") as out_fh:
                for span_off, span_len in spans:
                    fh.seek(span_off)
                    left = span_len
                    while left > 0:
                        block = fh.read(min(left, CHUNK_SIZE))
                        if not block:
                            raise EOFError(f"Unexpected EOF extracting {entry.name}")
                        out_fh.write(block)
                        digest.update(block)
                        left -= len(block)

            total_written += entry.size
            orig_sha = digest.hexdigest()
            manifest_files[entry.name] = {
                "toc_name": entry.name,
                "toc_entry_offset": entry.toc_entry_offset,
                "pak": entry.pak,
                "sector": entry.sector,
                "orig_size": entry.size,
                "allocated_bytes": entry.allocated_bytes,
                "iso_offset": iso_off,
                "orig_sha256": orig_sha,
            }

        manifest = {
            "iso_size": iso_size,
            "system_cnf_iso_offset": sys_file.single_iso_offset(0, sys_file.size),
            "system_cnf_size": sys_file.size,
            "system_cnf_sha256": sha256_bytes(sys_bytes),
            "toc_iso_offset": toc_file.single_iso_offset(0, toc_file.size),
            "toc_size": toc_file.size,
            "toc_sha256": sha256_bytes(toc_bytes),
            "files": manifest_files,
        }
        (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    print(f"Extracted {len(manifest_files) + 2} files ({total_written / (1024**2):.2f} MiB) to {out_dir}")
    print(f"  SYSTEM.CNF sha256: {manifest['system_cnf_sha256']}")
    print(f"  GODOFWAR.TOC sha256: {manifest['toc_sha256']}")
    for name, info in manifest_files.items():
        print(f"  {name}: {info['orig_size']:,} bytes sha256={info['orig_sha256']}")
    return 0


def _find_case_insensitive(directory: Path, target_name: str) -> Path | None:
    exact = directory / target_name
    if exact.is_file():
        return exact
    target_lower = target_name.lower()
    for child in directory.iterdir():
        if child.is_file() and child.name.lower() == target_lower:
            return child
    return None


def _copy_stream_with_progress(src: Path, dst: Path, total_size: int) -> None:
    copied = 0
    next_report = PROGRESS_STEP
    with src.open("rb") as src_fh, dst.open("wb") as dst_fh:
        while True:
            block = src_fh.read(CHUNK_SIZE)
            if not block:
                break
            dst_fh.write(block)
            copied += len(block)
            if copied >= next_report or copied == total_size:
                pct = (copied / total_size) * 100.0 if total_size else 100.0
                print(f"  copy progress: {copied / (1024**2):.1f} / {total_size / (1024**2):.1f} MiB ({pct:.1f}%)")
                next_report += PROGRESS_STEP
        dst_fh.flush()
        os.fsync(dst_fh.fileno())


def cmd_apply(args: argparse.Namespace) -> int:
    orig_path = Path(args.orig_iso)
    out_path = Path(args.out_iso)
    patch_dir = Path(args.patch_dir)

    if orig_path.resolve() == out_path.resolve():
        raise ValueError("Refusing to overwrite original ISO: orig_iso and out_iso resolve to the same path")
    if out_path.exists() and os.path.samefile(orig_path, out_path):
        raise ValueError("Refusing to overwrite original ISO: orig_iso and out_iso point to the same file")

    manifest_path = patch_dir / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Missing manifest.json in {patch_dir}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    orig_size = orig_path.stat().st_size
    if orig_size != int(manifest["iso_size"]):
        raise ValueError(f"ISO size mismatch: expected {manifest['iso_size']}, got {orig_size}")

    with orig_path.open("rb") as fh:
        layout, toc_file, toc_bytes, _, sys_file, sys_bytes = _load_core_metadata(fh, orig_size)
        if sha256_bytes(sys_bytes) != manifest["system_cnf_sha256"]:
            raise ValueError("SYSTEM.CNF SHA-256 mismatch against manifest.json")
        if sha256_bytes(toc_bytes) != manifest["toc_sha256"]:
            raise ValueError("GODOFWAR.TOC SHA-256 mismatch against manifest.json")
        toc_iso_offset = toc_file.single_iso_offset(0, toc_file.size)
        if toc_iso_offset != int(manifest["toc_iso_offset"]) or len(toc_bytes) != int(manifest["toc_size"]):
            raise ValueError("GODOFWAR.TOC offset or size mismatch against manifest.json")

        # Validate every patch file, verify target ISO offsets, and reject overlaps before touching disk.
        patches: list[tuple[dict[str, object], Path, int, str, int, int, int]] = []
        write_intervals: list[tuple[int, int, str]] = []
        toc_buf = bytearray(toc_bytes)
        for name, info in manifest["files"].items():
            patch_file = _find_case_insensitive(patch_dir, name)
            if patch_file is None:
                continue
            new_size = patch_file.stat().st_size
            orig_allocated = int(info["allocated_bytes"])
            target_sector = int(info.get("target_sector", info["sector"]))
            target_iso_off = int(info.get("target_iso_offset", info["iso_offset"]))
            target_allocated = int(info.get("target_allocated_bytes", orig_allocated))

            if new_size > target_allocated:
                raise ValueError(
                    f"Patched {name} ({new_size:,} bytes) exceeds allocated slot ({target_allocated:,} bytes)"
                )
            if _is_cutscene_name(name):
                with patch_file.open("rb") as pfh:
                    magic = pfh.read(4)
                if magic != PSS_MAGIC:
                    raise ValueError(f"Patched {name} lacks PS2 PSS magic 000001ba (got {magic.hex()})")

            pak_file = _pak_for_index(layout, int(info["pak"]))
            orig_expected_offset = pak_file.single_iso_offset(int(info["sector"]) * SECTOR_SIZE, orig_allocated)
            if orig_expected_offset != int(info["iso_offset"]):
                raise ValueError(
                    f"Original ISO offset mismatch for {name}: expected {info['iso_offset']}, got {orig_expected_offset}"
                )
            target_expected_offset = pak_file.single_iso_offset(target_sector * SECTOR_SIZE, target_allocated)
            if target_expected_offset != target_iso_off:
                raise ValueError(
                    f"Target ISO offset mismatch for {name}: expected {target_iso_off}, got {target_expected_offset}"
                )

            write_intervals.append((target_iso_off, target_iso_off + target_allocated, name))
            toc_off = int(info["toc_entry_offset"])
            struct.pack_into("<I", toc_buf, toc_off + 16, new_size)
            struct.pack_into("<I", toc_buf, toc_off + 20, target_sector)
            patches.append((info, patch_file, new_size, sha256_file(patch_file), target_iso_off, target_allocated, target_sector))

    if not patches:
        raise ValueError(f"No matching patched files found in {patch_dir}")

    write_intervals.sort()
    for idx in range(len(write_intervals) - 1):
        prev_start, prev_end, prev_name = write_intervals[idx]
        cur_start, _, cur_name = write_intervals[idx + 1]
        if prev_end > cur_start:
            raise ValueError(
                f"Overlapping target write ranges: {prev_name} [{prev_start:,}..{prev_end:,}) vs {cur_name} [{cur_start:,}..)"
            )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    print(f"Copying {orig_path} -> {out_path}...")
    _copy_stream_with_progress(orig_path, out_path, orig_size)

    patched_toc_bytes = bytes(toc_buf)
    patched_toc_sha = sha256_bytes(patched_toc_bytes)

    with out_path.open("r+b") as out_fh:
        for info, patch_file, new_size, patch_sha, iso_off, allocated, _ in patches:
            out_fh.seek(iso_off)
            with patch_file.open("rb") as pfh:
                while True:
                    block = pfh.read(CHUNK_SIZE)
                    if not block:
                        break
                    out_fh.write(block)
            pad_len = allocated - new_size
            if pad_len > 0:
                zero_chunk = b"\x00" * min(pad_len, CHUNK_SIZE)
                left = pad_len
                while left > 0:
                    step = min(left, len(zero_chunk))
                    out_fh.write(zero_chunk[:step])
                    left -= step

        out_fh.seek(toc_iso_offset)
        out_fh.write(patched_toc_bytes)
        out_fh.flush()
        os.fsync(out_fh.fileno())

        # Read-back verification of every written slice and updated TOC.
        for info, _, new_size, patch_sha, iso_off, allocated, _ in patches:
            actual_sha = sha256_iso_range(out_fh, [(iso_off, new_size)])
            if actual_sha != patch_sha:
                raise IOError(f"Read-back SHA-256 mismatch for {info['toc_name']}")
            pad_len = allocated - new_size
            if pad_len > 0:
                out_fh.seek(iso_off + new_size)
                left = pad_len
                while left > 0:
                    chunk = out_fh.read(min(left, CHUNK_SIZE))
                    if any(chunk):
                        raise IOError(f"Non-zero padding byte detected after {info['toc_name']}")
                    left -= len(chunk)

        verify_toc = read_exact_at(out_fh, toc_iso_offset, len(patched_toc_bytes))
        if sha256_bytes(verify_toc) != patched_toc_sha:
            raise IOError("Read-back SHA-256 mismatch for GODOFWAR.TOC")

    print(f"Patched ISO verified: {out_path}")
    for info, _, new_size, patch_sha, _, _, target_sec in patches:
        print(f"  {info['toc_name']}: {info['orig_size']:,} -> {new_size:,} bytes (sector {target_sec}) sha256={patch_sha}")
    print(f"  GODOFWAR.TOC sha256: {patched_toc_sha}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="God of War (PS2 DVD-9) dual-layer ISO slice extractor and patcher")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_inspect = sub.add_parser("inspect", help="Inspect dual-layer ISO layout, TOC, PAKs, and cutscene magic bytes")
    p_inspect.add_argument("iso", help="Path to PS2 ISO image")
    p_inspect.set_defaults(func=cmd_inspect)

    p_extract = sub.add_parser("extract", help="Extract SYSTEM.CNF, GODOFWAR.TOC, and selected TOC files")
    p_extract.add_argument("iso", help="Path to source PS2 ISO image")
    p_extract.add_argument("--out", required=True, help="Output directory for extracted files and manifest.json")
    p_extract.add_argument("--files", default="", help="Comma-separated TOC filenames (e.g. SEMO01.PSS,SEMO01.PSW)")
    p_extract.set_defaults(func=cmd_extract)

    p_apply = sub.add_parser("apply", help="Create a patched ISO copy without modifying the original ISO")
    p_apply.add_argument("orig_iso", help="Path to original unmodified PS2 ISO")
    p_apply.add_argument("out_iso", help="Path to new patched PS2 ISO output")
    p_apply.add_argument("--patch-dir", required=True, help="Directory containing manifest.json and patched files")
    p_apply.set_defaults(func=cmd_apply)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
