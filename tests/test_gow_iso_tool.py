#!/usr/bin/env python3
"""Unit tests for gow_iso_tool.py covering real GoW1 TOC parsing and dual-layer ISO extract/apply."""

from __future__ import annotations

import hashlib
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tools"))
import gow_iso_tool  # noqa: E402

SECTOR = gow_iso_tool.SECTOR_SIZE
TOBIICHI_REPO = Path("/root/Documents/Codex/2026-12-07-new-chat/.research/Tobiichi-Port")
SRT_GOW1_DIR = REPO_ROOT / "subtitles" / "srt" / "GoW1"


def _build_iso_dir_record(
    file_id: bytes,
    extent_lba: int,
    data_len: int,
    flags: int = 0x00,
) -> bytes:
    rec_len = 33 + len(file_id)
    if rec_len % 2 != 0:
        rec_len += 1
    buf = bytearray(rec_len)
    buf[0] = rec_len
    struct.pack_into("<II", buf, 2, extent_lba, extent_lba)
    # ISO9660 stores big-endian after little-endian, only LE is used here; fill both for realism.
    struct.pack_into(">I", buf, 6, extent_lba)
    struct.pack_into("<I", buf, 10, data_len)
    struct.pack_into(">I", buf, 14, data_len)
    buf[25] = flags
    buf[28:32] = struct.pack("<HH", 1, 1)
    buf[32] = len(file_id)
    buf[33 : 33 + len(file_id)] = file_id
    return bytes(buf)


def _pack_directory_sector(entries: list[tuple[bytes, int, int, int]]) -> bytes:
    sector = bytearray(SECTOR)
    pos = 0
    for file_id, lba, size, flags in entries:
        rec = _build_iso_dir_record(file_id, lba, size, flags)
        assert pos + len(rec) <= SECTOR
        sector[pos : pos + len(rec)] = rec
        pos += len(rec)
    return bytes(sector)


def _build_pvd(volume_sectors: int, root_lba: int, root_size: int) -> bytes:
    pvd = bytearray(SECTOR)
    pvd[0] = 1
    pvd[1:6] = b"CD001"
    pvd[6] = 1
    struct.pack_into("<I", pvd, 80, volume_sectors)
    struct.pack_into(">I", pvd, 84, volume_sectors)
    struct.pack_into("<HH", pvd, 128, SECTOR, SECTOR)
    root_rec = _build_iso_dir_record(b"\x00", root_lba, root_size, flags=0x02)
    pvd[156 : 156 + len(root_rec)] = root_rec
    return bytes(pvd)


def _toc_record(name: str, pak: int, size: int, sector: int) -> bytes:
    buf = bytearray(24)
    raw = name.encode("ascii")
    assert len(raw) <= 11
    buf[: len(raw)] = raw
    struct.pack_into("<III", buf, 12, pak, size, sector)
    return bytes(buf)


def _create_synthetic_dual_layer_iso(iso_path: Path) -> dict[str, bytes]:
    """Create a ~2 MiB dual-layer ISO9660 image with Layer 0 + Layer 1 PAKs and TOC."""
    layer0_sectors = 512  # 1 MiB
    layer1_sectors = 512  # 1 MiB (total 1024 sectors = 2 MiB)
    total_sectors = layer0_sectors + layer1_sectors
    image = bytearray(total_sectors * SECTOR)

    sys_cnf = b"BOOT2 = cdrom0:\\SCUS_973.99;1\r\nVER = 1.00\r\nVMODE = NTSC\r\n"

    # Fake cutscenes with 00 00 01 BA header and recognizable payloads.
    semo_pss = gow_iso_tool.PSS_MAGIC + (b"SEMOPSS_" * 600) + b"END_PSS"  # 4811 bytes (3 sectors = 6144)
    semo_psw = gow_iso_tool.PSS_MAGIC + (b"SEMOPSW_" * 500) + b"END_PSW"  # 4011 bytes (2 sectors = 4096)
    l1_pss = gow_iso_tool.PSS_MAGIC + (b"LAYER1PS" * 700) + b"END_L1"     # 5610 bytes (3 sectors = 6144)

    # Layer 0 layout (LBA relative to 0):
    #   16: PVD0
    #   18: Root0 dir
    #   20: SYSTEM.CNF
    #   22: GODOFWAR.TOC
    #   24..: PART1.PAK (multi-extent across 2 extents in Layer 0 to exercise multi-extent!)
    part1_ext1_lba = 24
    part1_ext1_len = 4 * SECTOR  # 8192 bytes (holds SEMO01.PSS at sector 0..3)
    part1_ext2_lba = 30          # intentionally non-contiguous gap to test multi-extent mapping!
    part1_ext2_len = 4 * SECTOR  # 8192 bytes (holds SEMO01.PSW at sector 4..6)
    part1_total_len = part1_ext1_len + part1_ext2_len

    # Inside PART1.PAK logical space:
    #   SEMO01.PSS at sector 0 (in extent 1)
    #   SEMO01.PSW at sector 4 (in extent 2)
    semo_pss_sec = 0
    semo_psw_sec = 4

    # Layer 1 layout:
    #   layer1_base_sec = layer0_sectors - 16 = 496
    #   Layer 1 PVD at sector 496 + 16 = 512 (exact end of Layer 0)
    #   Layer 1 Root dir at relative LBA 18 -> abs sector 496 + 18 = 514
    #   PART2.PAK at relative LBA 20 -> abs sector 496 + 20 = 516
    layer1_base_sec = layer0_sectors - 16
    part2_rel_lba = 20
    part2_len = 8 * SECTOR
    l1_pss_sec = 2  # sector 2 inside PART2.PAK

    toc_bytes = (
        _toc_record("SEMO01.PSS", 0, len(semo_pss), semo_pss_sec)
        + _toc_record("SEMO01.PSW", 0, len(semo_psw), semo_psw_sec)
        + _toc_record("L1TEST1.PSS", 1, len(l1_pss), l1_pss_sec)
        + (b"\x00" * 24)
    )

    root0_dir = _pack_directory_sector(
        [
            (b"\x00", 18, SECTOR, 0x02),
            (b"\x01", 18, SECTOR, 0x02),
            (b"SYSTEM.CNF;1", 20, len(sys_cnf), 0x00),
            (b"GODOFWAR.TOC;1", 22, len(toc_bytes), 0x00),
            (b"PART1.PAK;1", part1_ext1_lba, part1_ext1_len, 0x80),
            (b"PART1.PAK;1", part1_ext2_lba, part1_ext2_len, 0x00),
        ]
    )
    pvd0 = _build_pvd(layer0_sectors, 18, SECTOR)

    root1_dir = _pack_directory_sector(
        [
            (b"\x00", 18, SECTOR, 0x02),
            (b"\x01", 18, SECTOR, 0x02),
            # Include a mirrored SYSTEM.CNF in Layer 1 to verify Layer 0 isn't corrupted!
            (b"SYSTEM.CNF;1", 19, len(sys_cnf), 0x00),
            (b"PART2.PAK;1", part2_rel_lba, part2_len, 0x00),
        ]
    )
    pvd1 = _build_pvd(layer1_sectors, 18, SECTOR)

    def put(sector_idx: int, payload: bytes) -> None:
        start = sector_idx * SECTOR
        image[start : start + len(payload)] = payload

    put(16, pvd0)
    put(18, root0_dir)
    put(20, sys_cnf)
    put(22, toc_bytes)
    put(part1_ext1_lba + semo_pss_sec, semo_pss)
    put(part1_ext2_lba + (semo_psw_sec - 4), semo_psw)

    put(layer1_base_sec + 16, pvd1)
    put(layer1_base_sec + 18, root1_dir)
    put(layer1_base_sec + 19, sys_cnf)
    put(layer1_base_sec + part2_rel_lba + l1_pss_sec, l1_pss)

    assert part1_total_len == 8 * SECTOR
    iso_path.write_bytes(image)
    return {
        "SYSTEM.CNF": sys_cnf,
        "GODOFWAR.TOC": toc_bytes,
        "SEMO01.PSS": semo_pss,
        "SEMO01.PSW": semo_psw,
        "L1TEST1.PSS": l1_pss,
    }


class TestGowIsoTool(unittest.TestCase):
    def test_real_tobiichi_toc_and_srt_matches(self) -> None:
        toc_bytes = subprocess.check_output(
            ["git", "-C", str(TOBIICHI_REPO), "show", "HEAD:GODOFWAR.TOC"]
        )
        self.assertEqual(len(toc_bytes), 40068)
        entries = gow_iso_tool.parse_toc(toc_bytes)
        self.assertEqual(len(entries), 1669)

        by_name = {e.name.upper(): e for e in entries}
        expected = {
            "SEMO01.PSS": (0, 31440900, 778602),
            "SEMO01.PSW": (0, 31244292, 795553),
            "A01MP01.PSS": (0, 25067524, 973130),
            "A01MP01.PSW": (0, 25247748, 988285),
        }
        for name, (pak, size, sector) in expected.items():
            self.assertIn(name, by_name)
            e = by_name[name]
            self.assertEqual((e.pak, e.size, e.sector), (pak, size, sector))

        # Check all GoW1 SRT stems exist cleanly in TOC with PAK in {0, 1}
        srt_stems = sorted(p.stem.upper() for p in SRT_GOW1_DIR.glob("*.srt"))
        self.assertEqual(len(srt_stems), 37)
        for stem in srt_stems:
            for ext in (".PSS", ".PSW"):
                rec = by_name[stem + ext]
                self.assertIn(rec.pak, (0, 1))
                self.assertGreater(rec.size, 0)

    def test_dual_layer_inspect_extract_apply_and_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            orig_iso = tmp_dir / "orig.iso"
            expected = _create_synthetic_dual_layer_iso(orig_iso)
            orig_iso_sha = gow_iso_tool.sha256_file(orig_iso)

            # 1. Inspect succeeds and reports Layer 0 + Layer 1
            rc = gow_iso_tool.main(["inspect", str(orig_iso)])
            self.assertEqual(rc, 0)

            # 2. Extract SEMO01.PSS, SEMO01.PSW (Layer 0) and L1TEST1.PSS (Layer 1)
            extracted_dir = tmp_dir / "extracted"
            rc = gow_iso_tool.main(
                [
                    "extract",
                    str(orig_iso),
                    "--out",
                    str(extracted_dir),
                    "--files",
                    "SEMO01.PSS,SEMO01.PSW,L1TEST1.PSS",
                ]
            )
            self.assertEqual(rc, 0)

            for fname, data in expected.items():
                self.assertEqual((extracted_dir / fname).read_bytes(), data)

            manifest = json.loads((extracted_dir / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["iso_size"], orig_iso.stat().st_size)
            self.assertEqual(manifest["toc_sha256"], hashlib.sha256(expected["GODOFWAR.TOC"]).hexdigest())
            self.assertEqual(set(manifest["files"].keys()), {"SEMO01.PSS", "SEMO01.PSW", "L1TEST1.PSS"})

            # 3. Refuses to overwrite original ISO
            with self.assertRaises(ValueError):
                gow_iso_tool.main(
                    ["apply", str(orig_iso), str(orig_iso), "--patch-dir", str(extracted_dir)]
                )

            # 4. Refuses when patched file exceeds allocated_bytes even by 1 byte
            oversize_dir = tmp_dir / "oversize"
            oversize_dir.mkdir()
            (oversize_dir / "manifest.json").write_text(
                (extracted_dir / "manifest.json").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            alloc = int(manifest["files"]["SEMO01.PSS"]["allocated_bytes"])
            (oversize_dir / "SEMO01.PSS").write_bytes(gow_iso_tool.PSS_MAGIC + b"X" * (alloc - 3))
            with self.assertRaises(ValueError):
                gow_iso_tool.main(
                    ["apply", str(orig_iso), str(tmp_dir / "bad.iso"), "--patch-dir", str(oversize_dir)]
                )
            self.assertFalse((tmp_dir / "bad.iso").exists())

            # 5. Patch all 3 files to smaller sizes and apply to a new ISO copy
            patch_dir = tmp_dir / "patched"
            patch_dir.mkdir()
            (patch_dir / "manifest.json").write_text(
                (extracted_dir / "manifest.json").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            patched_blobs = {
                "SEMO01.PSS": gow_iso_tool.PSS_MAGIC + b"TURKCE_SEMO01_PSS_PATCHED" * 40,
                "SEMO01.PSW": gow_iso_tool.PSS_MAGIC + b"TURKCE_SEMO01_PSW_PATCHED" * 30,
                "L1TEST1.PSS": gow_iso_tool.PSS_MAGIC + b"TURKCE_LAYER1_PSS_PATCHED" * 50,
            }
            for k, blob in patched_blobs.items():
                self.assertLess(len(blob), len(expected[k]))
                (patch_dir / k).write_bytes(blob)

            patched_iso = tmp_dir / "patched.iso"
            rc = gow_iso_tool.main(
                ["apply", str(orig_iso), str(patched_iso), "--patch-dir", str(patch_dir)]
            )
            self.assertEqual(rc, 0)

            # Original ISO untouched
            self.assertEqual(gow_iso_tool.sha256_file(orig_iso), orig_iso_sha)

            # Re-inspect and re-extract from patched ISO
            self.assertEqual(gow_iso_tool.main(["inspect", str(patched_iso)]), 0)
            reextracted_dir = tmp_dir / "reextracted"
            self.assertEqual(
                gow_iso_tool.main(
                    [
                        "extract",
                        str(patched_iso),
                        "--out",
                        str(reextracted_dir),
                        "--files",
                        "SEMO01.PSS,SEMO01.PSW,L1TEST1.PSS",
                    ]
                ),
                0,
            )
            for k, blob in patched_blobs.items():
                self.assertEqual((reextracted_dir / k).read_bytes(), blob)

            # Verify zero-padding up to allocated_bytes in patched ISO
            with patched_iso.open("rb") as pfh:
                for k, blob in patched_blobs.items():
                    info = manifest["files"][k]
                    off = int(info["iso_offset"])
                    allocated = int(info["allocated_bytes"])
                    pfh.seek(off + len(blob))
                    trailing = pfh.read(allocated - len(blob))
                    self.assertTrue(all(b == 0 for b in trailing), f"Non-zero padding for {k}")

            # Verify updated TOC sizes
            patched_toc = (reextracted_dir / "GODOFWAR.TOC").read_bytes()
            patched_entries = {e.name: e for e in gow_iso_tool.parse_toc(patched_toc)}
            for k, blob in patched_blobs.items():
                self.assertEqual(patched_entries[k].size, len(blob))

    def test_relocation_into_trailing_slack_and_overlap_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            orig_iso = tmp_dir / "orig.iso"
            _create_synthetic_dual_layer_iso(orig_iso)

            extracted_dir = tmp_dir / "extracted"
            self.assertEqual(
                gow_iso_tool.main(
                    ["extract", str(orig_iso), "--out", str(extracted_dir), "--files", "SEMO01.PSS,SEMO01.PSW"]
                ),
                0,
            )
            manifest = json.loads((extracted_dir / "manifest.json").read_text(encoding="utf-8"))

            # Shrink SEMO01.PSS (was 3 sectors: 0,1,2 -> 1 sector: 0), freeing sectors 1..2 inside extent 1
            reloc_dir = tmp_dir / "reloc"
            reloc_dir.mkdir()
            small_pss = gow_iso_tool.PSS_MAGIC + b"SMALL" * 100
            grown_psw = gow_iso_tool.PSS_MAGIC + b"GROWN_PSW_" * 400
            (reloc_dir / "SEMO01.PSS").write_bytes(small_pss)
            (reloc_dir / "SEMO01.PSW").write_bytes(grown_psw)

            # 1. Overlapping intervals MUST be refused before touching disk
            bad_manifest = json.loads(json.dumps(manifest))
            pss_off = int(bad_manifest["files"]["SEMO01.PSS"]["iso_offset"])
            bad_manifest["files"]["SEMO01.PSS"]["target_allocated_bytes"] = 4096  # covers sector 0..1
            bad_manifest["files"]["SEMO01.PSW"]["target_sector"] = 1
            bad_manifest["files"]["SEMO01.PSW"]["target_iso_offset"] = pss_off + 2048  # overlaps sector 1!
            bad_manifest["files"]["SEMO01.PSW"]["target_allocated_bytes"] = 4096
            (reloc_dir / "manifest.json").write_text(json.dumps(bad_manifest), encoding="utf-8")
            with self.assertRaises(ValueError):
                gow_iso_tool.main(["apply", str(orig_iso), str(tmp_dir / "overlap.iso"), "--patch-dir", str(reloc_dir)])
            self.assertFalse((tmp_dir / "overlap.iso").exists())

            # 2. Non-overlapping relocation: SEMO01.PSS -> sector 0 (2048 B), SEMO01.PSW -> sector 1 (4096 B)
            good_manifest = json.loads(json.dumps(manifest))
            good_manifest["files"]["SEMO01.PSS"]["target_allocated_bytes"] = 2048
            good_manifest["files"]["SEMO01.PSW"]["target_sector"] = 1
            good_manifest["files"]["SEMO01.PSW"]["target_iso_offset"] = pss_off + 2048
            good_manifest["files"]["SEMO01.PSW"]["target_allocated_bytes"] = 4096
            (reloc_dir / "manifest.json").write_text(json.dumps(good_manifest), encoding="utf-8")

            reloc_iso = tmp_dir / "reloc.iso"
            self.assertEqual(
                gow_iso_tool.main(["apply", str(orig_iso), str(reloc_iso), "--patch-dir", str(reloc_dir)]),
                0,
            )

            reextracted = tmp_dir / "reextracted"
            self.assertEqual(
                gow_iso_tool.main(
                    ["extract", str(reloc_iso), "--out", str(reextracted), "--files", "SEMO01.PSS,SEMO01.PSW"]
                ),
                0,
            )
            self.assertEqual((reextracted / "SEMO01.PSS").read_bytes(), small_pss)
            self.assertEqual((reextracted / "SEMO01.PSW").read_bytes(), grown_psw)
            toc_entries = {e.name: e for e in gow_iso_tool.parse_toc((reextracted / "GODOFWAR.TOC").read_bytes())}
            self.assertEqual((toc_entries["SEMO01.PSS"].sector, toc_entries["SEMO01.PSS"].size), (0, len(small_pss)))
            self.assertEqual((toc_entries["SEMO01.PSW"].sector, toc_entries["SEMO01.PSW"].size), (1, len(grown_psw)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
