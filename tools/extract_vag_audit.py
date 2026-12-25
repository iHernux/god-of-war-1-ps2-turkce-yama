#!/usr/bin/env python3
"""Extract unique GoW1 .VAG voice/audio streams and scan WAD SBK sound banks."""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
for candidate in (SCRIPT_DIR, Path.home() / "gow_stage3b"):
    if (candidate / "gow_iso_tool.py").is_file() and str(candidate) not in sys.path:
        sys.path.insert(0, str(candidate))

import gow_iso_tool

SECTOR_SIZE = gow_iso_tool.SECTOR_SIZE
VAGP_HEADER_SIZE = 48
VAGP_DEFAULT_RATE = 22050
TAG_GOW1_ENTITY_COUNT = 24
TAG_GOW1_SERVER_INSTANCE = 30
SBK_SBLK_MAGIC = 0x18
SBK_VAG_MAGIC = 0x40018


def parse_vagp_header(data: bytes) -> dict[str, Any]:
    """Parse a 48-byte big-endian PS2 VAGp header if present."""
    magic_bytes = data[:4]
    magic_hex = magic_bytes.hex()
    if len(data) >= VAGP_HEADER_SIZE and magic_bytes == b"VAGp":
        data_size, sample_rate = struct.unpack_from(">II", data, 12)
        duration_sec = round((data_size / 16.0 * 28.0) / sample_rate, 3) if sample_rate > 0 else 0.0
        return {
            "magic": "VAGp",
            "data_size": data_size,
            "sample_rate": sample_rate,
            "duration_sec": duration_sec,
        }
    return {
        "magic": magic_hex,
        "data_size": None,
        "sample_rate": None,
        "duration_sec": None,
    }


def wrap_vagp(adpcm: bytes, name: str, sample_rate: int = VAGP_DEFAULT_RATE) -> bytes:
    """Wrap raw PS2 SPU ADPCM frames in a minimal 48-byte VAGp container."""
    label = name.encode("ascii", errors="ignore")[:16].ljust(16, b"\x00")
    return struct.pack(">4sIIII12x16s", b"VAGp", 0x20, 0, len(adpcm), sample_rate, label) + adpcm


def _parse_single_sbk(
    payload: bytes,
    wad_name: str,
    tag_name: str,
    dump_voice_dir: Path | None = None,
) -> list[dict[str, Any]]:
    if len(payload) < 8:
        return []
    magic, sounds_count = struct.unpack_from("<II", payload, 0)
    if magic not in (SBK_SBLK_MAGIC, SBK_VAG_MAGIC):
        return []
    table_end = 8 + sounds_count * 28
    if table_end > len(payload):
        return []

    id_to_names: dict[int, list[str]] = {}
    all_names: list[str] = []
    for idx in range(sounds_count):
        off = 8 + idx * 28
        sname = payload[off : off + 24].split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
        stream_id = struct.unpack_from("<I", payload, off + 24)[0]
        if sname:
            all_names.append(sname)
            id_to_names.setdefault(stream_id, []).append(sname)

    if magic == SBK_VAG_MAGIC:
        return [
            {"snd": sname, "wad": wad_name, "bank": tag_name, "type": "sbk_vag"}
            for sname in all_names
        ]

    if table_end + 24 > len(payload):
        return []
    hdr_start, hdr_size, strm_start, strm_size = struct.unpack_from("<IIII", payload, table_end + 8)
    hdr_abs = table_end + hdr_start
    strm_abs = table_end + strm_start
    if hdr_abs + hdr_size > len(payload) or hdr_size < 0x40:
        return []

    hdr = payload[hdr_abs : hdr_abs + hdr_size]
    strm = payload[strm_abs : strm_abs + strm_size] if (strm_size and strm_abs + strm_size <= len(payload)) else b""
    bank_sounds_count = struct.unpack_from("<H", hdr, 0x16)[0]
    commands_start = struct.unpack_from("<I", hdr, 0x20)[0]
    smpd_start = struct.unpack_from("<I", hdr, 0x34)[0]

    records: list[dict[str, Any]] = []
    for bs_idx in range(bank_sounds_count):
        info_off = 0x40 + bs_idx * 12
        if info_off + 12 > len(hdr):
            break
        cmd_count = hdr[info_off + 4]
        cmd_offset = struct.unpack_from("<I", hdr, info_off + 8)[0]

        vags: list[str] = []
        samples: list[tuple[int, int]] = []
        for c_idx in range(cmd_count):
            c_off = commands_start + cmd_offset + c_idx * 8
            if c_off + 8 > len(hdr):
                break
            u0 = struct.unpack_from("<I", hdr, c_off)[0]
            cmd = u0 >> 24
            addr = u0 & 0xFFFFFF
            ref_off = smpd_start + addr
            if cmd == 7 and ref_off + 16 <= len(hdr):
                stem = hdr[ref_off + 8 : ref_off + 16].split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
                if stem:
                    vags.append(stem)
            elif cmd == 1 and ref_off + 24 <= len(hdr):
                adp_off, adp_sz = struct.unpack_from("<II", hdr, ref_off + 16)
                if adp_sz > 0 and adp_off + adp_sz <= len(strm):
                    samples.append((adp_off, adp_sz))

        for sname in id_to_names.get(bs_idx, []):
            if vags:
                records.append(
                    {
                        "snd": sname,
                        "wad": wad_name,
                        "bank": tag_name,
                        "type": "vag",
                        "vag": vags[0],
                        "vags": vags,
                    }
                )
            elif samples:
                seen_chunks: set[tuple[int, int]] = set()
                adpcm_parts: list[bytes] = []
                for chunk in samples:
                    if chunk not in seen_chunks:
                        seen_chunks.add(chunk)
                        adpcm_parts.append(strm[chunk[0] : chunk[0] + chunk[1]])
                total_adpcm = sum(len(p) for p in adpcm_parts)
                dumped_file: str | None = None
                if dump_voice_dir is not None and sname.upper().startswith(("SND_MI_", "SND_HL_")):
                    dump_voice_dir.mkdir(parents=True, exist_ok=True)
                    out_vag = dump_voice_dir / f"{sname}.vag"
                    out_vag.write_bytes(wrap_vagp(b"".join(adpcm_parts), sname))
                    dumped_file = out_vag.name
                records.append(
                    {
                        "snd": sname,
                        "wad": wad_name,
                        "bank": tag_name,
                        "type": "inbank",
                        "adpcm_size": total_adpcm,
                        "duration_sec": round((total_adpcm / 16.0 * 28.0) / VAGP_DEFAULT_RATE, 3),
                        "dumped_file": dumped_file,
                    }
                )
            else:
                records.append({"snd": sname, "wad": wad_name, "bank": tag_name, "type": "empty"})
    return records


def parse_wad_sbks(
    wad_bytes: bytes,
    wad_name: str,
    dump_voice_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """Scan an in-memory GoW1 WAD buffer for SBK sound banks and return SND_* entries."""
    results: list[dict[str, Any]] = []
    pos = 0
    total = len(wad_bytes)
    while pos + 32 <= total:
        tag_id, _flags, size = struct.unpack_from("<HHI", wad_bytes, pos)
        tag_name = wad_bytes[pos + 8 : pos + 32].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        if tag_id == TAG_GOW1_ENTITY_COUNT:
            size = 0
        ds = pos + 32
        if ds + size > total:
            break
        if tag_id == TAG_GOW1_SERVER_INSTANCE and size >= 8:
            payload = wad_bytes[ds : ds + size]
            results.extend(_parse_single_sbk(payload, wad_name, tag_name, dump_voice_dir=dump_voice_dir))
        pos = ((ds + size + 15) // 16) * 16
    return results


def extract_vag_audit(iso_path: Path, out_dir: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    """Extract all unique .VAG streams and build SBK sound mapping from a GoW1 ISO."""
    vags_dir = out_dir / "vags"
    inbank_dir = out_dir / "inbank_voices"
    vags_dir.mkdir(parents=True, exist_ok=True)
    inbank_dir.mkdir(parents=True, exist_ok=True)

    iso_size = iso_path.stat().st_size
    vag_entries_meta: dict[str, dict[str, Any]] = {}
    sbk_map: dict[str, list[dict[str, Any]]] = {}

    with iso_path.open("rb") as fh:
        layout, _toc_file, _toc_bytes, entries, _sys_file, _sys_bytes = gow_iso_tool._load_core_metadata(fh, iso_size)

        unique_vags: dict[str, gow_iso_tool.TocEntry] = {}
        unique_wads: dict[tuple[str, int, int], gow_iso_tool.TocEntry] = {}
        for entry in entries:
            upper = entry.name.upper()
            if upper.endswith(".VAG") and entry.name not in unique_vags:
                unique_vags[entry.name] = entry
            elif upper.endswith(".WAD"):
                key = (entry.name, entry.pak, entry.sector)
                unique_wads.setdefault(key, entry)

        for idx, (vname, entry) in enumerate(sorted(unique_vags.items()), start=1):
            pak_file = gow_iso_tool._pak_for_index(layout, entry.pak)
            data = gow_iso_tool.read_iso_file_bytes(fh, pak_file, entry.sector * SECTOR_SIZE, entry.size)
            (vags_dir / vname).write_bytes(data)
            info = parse_vagp_header(data)
            info.update({"name": vname, "pak": entry.pak, "sector": entry.sector, "size": entry.size})
            vag_entries_meta[vname] = info
            if idx % 50 == 0 or idx == len(unique_vags):
                print(f"[VAG {idx}/{len(unique_vags)}] {vname}: {entry.size:,} B ({info['magic']})", flush=True)

        for idx, ((wname, _pak, _sec), entry) in enumerate(sorted(unique_wads.items()), start=1):
            pak_file = gow_iso_tool._pak_for_index(layout, entry.pak)
            wad_bytes = gow_iso_tool.read_iso_file_bytes(fh, pak_file, entry.sector * SECTOR_SIZE, entry.size)
            for rec in parse_wad_sbks(wad_bytes, wname, dump_voice_dir=inbank_dir):
                sbk_map.setdefault(rec["snd"], []).append(rec)
            if idx % 100 == 0 or idx == len(unique_wads):
                print(f"[WAD {idx}/{len(unique_wads)}] mapped {len(sbk_map)} SND_* entries", flush=True)

    vag_audit_meta = {
        "iso_name": iso_path.name,
        "iso_size": iso_size,
        "vag_count": len(vag_entries_meta),
        "entries": vag_entries_meta,
    }
    sbk_summary = {
        "sound_count": len(sbk_map),
        "sounds": sbk_map,
    }
    (out_dir / "vag_audit_meta.json").write_text(json.dumps(vag_audit_meta, indent=2) + "\n", encoding="utf-8")
    (out_dir / "sbk_map.json").write_text(json.dumps(sbk_summary, indent=2) + "\n", encoding="utf-8")
    return vag_audit_meta, sbk_summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Extract unique GoW1 .VAG streams and scan WAD SBK maps")
    parser.add_argument("--iso", required=True, help="Path to unmodified God of War (USA).iso")
    parser.add_argument("--out-dir", required=True, help="Output directory for vags/, inbank_voices/, and JSON metadata")
    args = parser.parse_args(argv)

    vag_meta, sbk_summary = extract_vag_audit(Path(args.iso).expanduser(), Path(args.out_dir).expanduser())
    print(f"Done: {vag_meta['vag_count']} unique VAGs, {sbk_summary['sound_count']} SND_* entries -> {args.out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
