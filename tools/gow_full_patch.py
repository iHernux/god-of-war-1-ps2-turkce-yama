#!/usr/bin/env python3
"""Resumable on-device patcher for God of War (USA, SCUS-97399) Turkish ISO."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import time
from pathlib import Path
from typing import BinaryIO

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import gow_iso_tool
import gow_pss_patcher

SECTOR_SIZE = gow_iso_tool.SECTOR_SIZE
PSS_MAGIC = b"\x00\x00\x01\xba"
CHUNK_SIZE = 1024 * 1024
WAD_NAMES = ("R_PERM.WAD", "R_SHELL.WAD")


def align_up(size: int, align: int = SECTOR_SIZE) -> int:
    return ((size + align - 1) // align) * align


def _atomic_write_json(path: Path, payload: dict[str, object]) -> None:
    tmp = path.with_name(f"{path.name}.tmp")
    tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _extract_entry_stream(
    fh: BinaryIO,
    pak_file: gow_iso_tool.IsoFile,
    entry: gow_iso_tool.TocEntry,
    out_path: Path | None,
) -> tuple[int, str]:
    """Stream a TOC entry from ISO, verifying PSS magic when applicable, returning (iso_offset, sha256)."""
    rel_off = entry.sector * SECTOR_SIZE
    iso_offset = pak_file.single_iso_offset(rel_off, entry.size)
    spans = pak_file.map_span(rel_off, entry.size)

    digest = hashlib.sha256()
    head = bytearray()
    out_fh = out_path.open("wb") if out_path is not None else None
    try:
        for span_off, span_len in spans:
            fh.seek(span_off)
            left = span_len
            while left > 0:
                block = fh.read(min(left, CHUNK_SIZE))
                if not block:
                    raise EOFError(f"Unexpected EOF reading {entry.name} from ISO")
                if len(head) < 4:
                    head.extend(block[: 4 - len(head)])
                digest.update(block)
                if out_fh is not None:
                    out_fh.write(block)
                left -= len(block)
    finally:
        if out_fh is not None:
            out_fh.close()

    if entry.name.upper().endswith((".PSS", ".PSW")) and bytes(head) != PSS_MAGIC:
        raise ValueError(f"{entry.name} does not start with PS2 PSS magic 000001ba (got {bytes(head).hex()})")
    return iso_offset, digest.hexdigest()


def _load_valid_cache(
    done_path: Path,
    patched_path: Path,
    *,
    iso_size: int,
    sys_sha: str,
    toc_sha: str,
    entry: gow_iso_tool.TocEntry,
    iso_offset: int,
    srt_sha: str,
) -> dict[str, object] | None:
    if not done_path.is_file() or not patched_path.is_file():
        return None
    try:
        meta = json.loads(done_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    expected = {
        "iso_size": iso_size,
        "system_cnf_sha256": sys_sha,
        "toc_sha256": toc_sha,
        "toc_name": entry.name,
        "pak": entry.pak,
        "sector": entry.sector,
        "orig_size": entry.size,
        "iso_offset": iso_offset,
        "srt_sha256": srt_sha,
    }
    if any(meta.get(k) != v for k, v in expected.items()):
        return None
    if patched_path.stat().st_size != meta.get("patched_size"):
        return None
    if gow_iso_tool.sha256_file(patched_path) != meta.get("patched_sha256"):
        return None
    return meta


def _patch_single_pss(
    fh: BinaryIO,
    layout: gow_iso_tool.IsoLayout,
    entry: gow_iso_tool.TocEntry,
    srt_path: Path,
    tmp_raw_dir: Path,
    patched_dir: Path,
    fonts_dir: Path,
    *,
    iso_size: int,
    sys_sha: str,
    toc_sha: str,
    target_allocated_bytes: int | None = None,
    force: bool = False,
) -> dict[str, object]:
    pak_file = gow_iso_tool._pak_for_index(layout, entry.pak)
    iso_offset = pak_file.single_iso_offset(entry.sector * SECTOR_SIZE, entry.size)
    srt_sha = gow_iso_tool.sha256_file(srt_path)
    patched_path = patched_dir / entry.name
    done_path = patched_dir / f"{entry.name}.done.json"

    if not force:
        cached = _load_valid_cache(
            done_path,
            patched_path,
            iso_size=iso_size,
            sys_sha=sys_sha,
            toc_sha=toc_sha,
            entry=entry,
            iso_offset=iso_offset,
            srt_sha=srt_sha,
        )
        if cached is not None and (
            target_allocated_bytes is None or cached["patched_size"] <= target_allocated_bytes
        ):
            cached["cached"] = True
            return cached

    raw_path = tmp_raw_dir / entry.name
    tmp_out_path = patched_dir / f"{entry.name}.tmp.pss"
    slot_cap = target_allocated_bytes if target_allocated_bytes is not None else entry.allocated_bytes
    try:
        _, orig_sha = _extract_entry_stream(fh, pak_file, entry, raw_path)
        report = gow_pss_patcher.patch_pss_file(
            raw_path,
            srt_path,
            tmp_out_path,
            mode="4x3",
            allocated_bytes=slot_cap,
            fonts_dir=fonts_dir,
        )
        os.replace(tmp_out_path, patched_path)
        patched_size = patched_path.stat().st_size
        patched_sha = gow_iso_tool.sha256_file(patched_path)
        meta: dict[str, object] = {
            "iso_size": iso_size,
            "system_cnf_sha256": sys_sha,
            "toc_sha256": toc_sha,
            "toc_name": entry.name,
            "toc_entry_offset": entry.toc_entry_offset,
            "pak": entry.pak,
            "sector": entry.sector,
            "orig_size": entry.size,
            "allocated_bytes": entry.allocated_bytes,
            "iso_offset": iso_offset,
            "orig_sha256": orig_sha,
            "srt_sha256": srt_sha,
            "patched_size": patched_size,
            "patched_sha256": patched_sha,
            "frames": report["decoded_frames"],
            "audio_sha256": report["audio_sha256"],
        }
        _atomic_write_json(done_path, meta)
        meta["cached"] = False
        return meta
    finally:
        if raw_path.exists():
            raw_path.unlink()
        if tmp_out_path.exists():
            tmp_out_path.unlink()


def _select_donor_placement(
    donor: dict[str, object],
    pak0: gow_iso_tool.IsoFile,
    wad_alloc: int,
    *,
    require_natural_slack: bool,
) -> tuple[int, int, int] | None:
    """Return (donor_target_alloc, wad_target_sector, wad_target_iso_off) or None if incompatible."""
    donor_orig_alloc = int(donor["allocated_bytes"])
    donor_patched_aligned = align_up(int(donor["patched_size"]))
    max_donor_alloc = donor_orig_alloc - wad_alloc
    if max_donor_alloc <= 0:
        return None
    if require_natural_slack and donor_patched_aligned > max_donor_alloc:
        return None

    donor_target_alloc = donor_patched_aligned if require_natural_slack else max_donor_alloc
    wad_target_sector = int(donor["sector"]) + (donor_target_alloc // SECTOR_SIZE)
    wad_rel_off = wad_target_sector * SECTOR_SIZE
    try:
        wad_iso_off = pak0.single_iso_offset(wad_rel_off, wad_alloc)
    except ValueError:
        return None
    if wad_iso_off != int(donor["iso_offset"]) + donor_target_alloc:
        return None
    return donor_target_alloc, wad_target_sector, wad_iso_off


def _verify_disjoint_intervals(files_manifest: dict[str, dict[str, object]]) -> None:
    spans = sorted(
        (int(info["target_iso_offset"]), int(info["target_iso_offset"]) + int(info["target_allocated_bytes"]), name)
        for name, info in files_manifest.items()
    )
    for idx in range(len(spans) - 1):
        start_a, end_a, name_a = spans[idx]
        start_b, _, name_b = spans[idx + 1]
        if end_a > start_b:
            raise AssertionError(
                f"Overlapping target extents in manifest: {name_a} [{start_a}, {end_a}) vs {name_b} [{start_b}, ...)"
            )


def run_full_patch(
    orig_iso: Path,
    out_iso: Path,
    bundle_dir: Path,
    work_dir: Path,
    *,
    cleanup: bool = False,
) -> Path:
    if not orig_iso.is_file():
        raise FileNotFoundError(f"Original ISO not found: {orig_iso}")
    if out_iso.resolve() == orig_iso.resolve():
        raise ValueError("Refusing to overwrite original ISO in place")

    fonts_dir = bundle_dir / "fonts"
    srts_dir = bundle_dir / "srts"
    if not (fonts_dir / "NotoSans-Bold.ttf").is_file():
        raise FileNotFoundError(f"Bundled font missing: {fonts_dir / 'NotoSans-Bold.ttf'}")
    srt_files = sorted(srts_dir.glob("*.srt"))
    if not srt_files:
        raise FileNotFoundError(f"No .srt files found in {srts_dir}")
    for wad_name in WAD_NAMES:
        if not (bundle_dir / wad_name).is_file():
            raise FileNotFoundError(f"Bundled WAD missing: {bundle_dir / wad_name}")

    tmp_raw_dir = work_dir / "tmp_raw"
    patched_dir = work_dir / "patched"
    tmp_raw_dir.mkdir(parents=True, exist_ok=True)
    patched_dir.mkdir(parents=True, exist_ok=True)

    iso_size = orig_iso.stat().st_size
    with orig_iso.open("rb") as fh:
        layout, toc_file, toc_bytes, entries, sys_file, sys_bytes = gow_iso_tool._load_core_metadata(fh, iso_size)
        sys_sha = gow_iso_tool.sha256_bytes(sys_bytes)
        toc_sha = gow_iso_tool.sha256_bytes(toc_bytes)
        toc_by_name = gow_iso_tool._toc_lookup(entries)

        pss_records: dict[str, dict[str, object]] = {}
        pss_entries: dict[str, gow_iso_tool.TocEntry] = {}
        total = len(srt_files)
        for idx, srt_path in enumerate(srt_files, start=1):
            pss_name = f"{srt_path.stem.upper()}.PSS"
            matches = toc_by_name.get(pss_name)
            if not matches:
                raise KeyError(f"{pss_name} not found in GODOFWAR.TOC")
            if len(matches) != 1:
                raise ValueError(f"Expected 1 TOC entry for {pss_name}, found {len(matches)}")
            entry = matches[0]
            pss_entries[pss_name] = entry

            t0 = time.monotonic()
            meta = _patch_single_pss(
                fh,
                layout,
                entry,
                srt_path,
                tmp_raw_dir,
                patched_dir,
                fonts_dir,
                iso_size=iso_size,
                sys_sha=sys_sha,
                toc_sha=toc_sha,
            )
            elapsed = time.monotonic() - t0
            status = "cached" if meta.get("cached") else f"{elapsed:.1f}s"
            print(
                f"[{idx}/{total}] {pss_name}: {entry.size / (1024**2):.2f} MiB -> "
                f"{int(meta['patched_size']) / (1024**2):.2f} MiB ({status})",
                flush=True,
            )
            pss_records[pss_name] = meta

        wad_infos: list[dict[str, object]] = []
        for wad_name in WAD_NAMES:
            matches = toc_by_name.get(wad_name)
            if not matches or len(matches) != 1:
                raise KeyError(f"Expected unique TOC entry for {wad_name}")
            entry = matches[0]
            pak_file = gow_iso_tool._pak_for_index(layout, entry.pak)
            wad_iso_off, wad_orig_sha = _extract_entry_stream(fh, pak_file, entry, None)
            src_wad = bundle_dir / wad_name
            dst_wad = patched_dir / wad_name
            shutil.copy2(src_wad, dst_wad)
            wad_size = dst_wad.stat().st_size
            wad_infos.append(
                {
                    "entry": entry,
                    "iso_offset": wad_iso_off,
                    "orig_sha256": wad_orig_sha,
                    "new_size": wad_size,
                    "alloc_bytes": align_up(wad_size),
                }
            )

        pak0 = gow_iso_tool._pak_for_index(layout, 0)
        used_donors: set[str] = set()
        donor_alloc_overrides: dict[str, int] = {}
        wad_relocations: dict[str, tuple[int, int, int, str]] = {}

        for wad in sorted(wad_infos, key=lambda w: int(w["alloc_bytes"]), reverse=True):
            wad_entry: gow_iso_tool.TocEntry = wad["entry"]  # type: ignore[assignment]
            wad_alloc = int(wad["alloc_bytes"])

            # Pass 1: prefer Layer-0 cutscenes whose natural patched slack already fits the relocated WAD.
            natural_candidates: list[tuple[int, dict[str, object], tuple[int, int, int]]] = []
            for pss_name, rec in pss_records.items():
                if int(rec["pak"]) != 0 or pss_name in used_donors:
                    continue
                placement = _select_donor_placement(rec, pak0, wad_alloc, require_natural_slack=True)
                if placement is not None:
                    slack = int(rec["allocated_bytes"]) - align_up(int(rec["patched_size"]))
                    natural_candidates.append((slack, rec, placement))

            if natural_candidates:
                natural_candidates.sort(key=lambda item: item[0], reverse=True)
                _, chosen, (donor_alloc, wad_sec, wad_off) = natural_candidates[0]
            else:
                # Pass 2 fallback: shrink the largest eligible Layer-0 cutscene via bitrate backoff.
                fallback_candidates = []
                for pss_name, rec in pss_records.items():
                    if int(rec["pak"]) != 0 or pss_name in used_donors:
                        continue
                    placement = _select_donor_placement(rec, pak0, wad_alloc, require_natural_slack=False)
                    if placement is not None:
                        fallback_candidates.append((int(rec["allocated_bytes"]), rec, placement))
                if not fallback_candidates:
                    raise RuntimeError(f"No Layer-0 PSS donor available to relocate {wad_entry.name} ({wad_alloc} B)")
                fallback_candidates.sort(key=lambda item: item[0], reverse=True)
                _, chosen, (donor_alloc, wad_sec, wad_off) = fallback_candidates[0]
                chosen_name = str(chosen["toc_name"])
                chosen_srt = srts_dir / f"{Path(chosen_name).stem.lower()}.srt"
                print(f"[donor] Re-encoding {chosen_name} to cap {donor_alloc:,} B for {wad_entry.name}...", flush=True)
                chosen = _patch_single_pss(
                    fh,
                    layout,
                    pss_entries[chosen_name],
                    chosen_srt,
                    tmp_raw_dir,
                    patched_dir,
                    fonts_dir,
                    iso_size=iso_size,
                    sys_sha=sys_sha,
                    toc_sha=toc_sha,
                    target_allocated_bytes=donor_alloc,
                    force=True,
                )
                pss_records[chosen_name] = chosen
                # Re-pack WAD right after the tightened donor if it shrunk further, or keep max_donor_alloc.
                assert int(chosen["patched_size"]) <= donor_alloc

            chosen_name = str(chosen["toc_name"])
            used_donors.add(chosen_name)
            donor_alloc_overrides[chosen_name] = donor_alloc
            wad_relocations[wad_entry.name] = (wad_sec, wad_off, wad_alloc, chosen_name)

        files_manifest: dict[str, dict[str, object]] = {}
        for pss_name in sorted(pss_records):
            rec = pss_records[pss_name]
            target_alloc = donor_alloc_overrides.get(pss_name, align_up(int(rec["patched_size"])))
            files_manifest[pss_name] = {
                "toc_name": rec["toc_name"],
                "toc_entry_offset": rec["toc_entry_offset"],
                "pak": rec["pak"],
                "sector": rec["sector"],
                "orig_size": rec["orig_size"],
                "allocated_bytes": rec["allocated_bytes"],
                "iso_offset": rec["iso_offset"],
                "orig_sha256": rec["orig_sha256"],
                "target_sector": rec["sector"],
                "target_iso_offset": rec["iso_offset"],
                "target_allocated_bytes": target_alloc,
            }

        for wad in wad_infos:
            wad_entry = wad["entry"]  # type: ignore[assignment]
            wad_sec, wad_off, wad_alloc, donor_name = wad_relocations[wad_entry.name]
            print(
                f"[reloc] {wad_entry.name} ({int(wad['new_size']):,} B) -> "
                f"trailing slack of {donor_name} (sector {wad_sec}, iso_offset {wad_off:,})",
                flush=True,
            )
            files_manifest[wad_entry.name] = {
                "toc_name": wad_entry.name,
                "toc_entry_offset": wad_entry.toc_entry_offset,
                "pak": wad_entry.pak,
                "sector": wad_entry.sector,
                "orig_size": wad_entry.size,
                "allocated_bytes": wad_entry.allocated_bytes,
                "iso_offset": wad["iso_offset"],
                "orig_sha256": wad["orig_sha256"],
                "target_sector": wad_sec,
                "target_iso_offset": wad_off,
                "target_allocated_bytes": wad_alloc,
            }

        _verify_disjoint_intervals(files_manifest)
        manifest = {
            "iso_size": iso_size,
            "system_cnf_iso_offset": sys_file.single_iso_offset(0, sys_file.size),
            "system_cnf_size": sys_file.size,
            "system_cnf_sha256": sys_sha,
            "toc_iso_offset": toc_file.single_iso_offset(0, toc_file.size),
            "toc_size": toc_file.size,
            "toc_sha256": toc_sha,
            "files": files_manifest,
        }
        _atomic_write_json(patched_dir / "manifest.json", manifest)

    # All 39 patched files and manifest.json succeeded; safe to remove stale out_iso before copying.
    if out_iso.exists():
        out_iso.unlink()

    out_iso.parent.mkdir(parents=True, exist_ok=True)
    rc = gow_iso_tool.cmd_apply(
        argparse.Namespace(
            orig_iso=str(orig_iso),
            out_iso=str(out_iso),
            patch_dir=str(patched_dir),
        )
    )
    if rc != 0:
        raise RuntimeError(f"gow_iso_tool.cmd_apply failed with exit code {rc}")

    if cleanup:
        shutil.rmtree(work_dir, ignore_errors=True)
    return out_iso


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build 100% Turkish God of War (USA) PS2 ISO on device")
    parser.add_argument("--orig-iso", required=True, help="Path to unmodified God of War (USA).iso")
    parser.add_argument("--out-iso", required=True, help="Output path for patched Turkish ISO")
    parser.add_argument(
        "--bundle-dir",
        default=str(SCRIPT_DIR),
        help="Bundle directory containing fonts/, srts/, R_PERM.WAD, and R_SHELL.WAD (default: script directory)",
    )
    parser.add_argument(
        "--work-dir",
        default=None,
        help="Temporary working/resume directory (default: <out-iso-dir>/.gow_patch_work)",
    )
    parser.add_argument(
        "--cleanup",
        action="store_true",
        help="Delete temporary working directory after ISO build and verification succeed",
    )
    args = parser.parse_args(argv)

    orig_iso = Path(args.orig_iso).expanduser()
    out_iso = Path(args.out_iso).expanduser()
    bundle_dir = Path(args.bundle_dir).expanduser()
    work_dir = Path(args.work_dir).expanduser() if args.work_dir else out_iso.parent / ".gow_patch_work"

    run_full_patch(orig_iso, out_iso, bundle_dir, work_dir, cleanup=args.cleanup)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
