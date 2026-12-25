#!/usr/bin/env python3
"""Unit tests for extract_audio_audit.py (boundary start codes, real SEMO01 ADS/MP3, dual-layer ISO filter)."""

from __future__ import annotations

import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tools"))
import extract_audio_audit  # noqa: E402
import gow_iso_tool  # noqa: E402

SECTOR = gow_iso_tool.SECTOR_SIZE
REAL_SEMO01 = REPO_ROOT / "work" / "extracted" / "SEMO01.PSS"


def _minimal_pss(num_frames: int) -> bytes:
    """Build a valid minimal MPEG-PS (.PSS) stream with 1 pack header, num_frames 0xE0 PES, and 0xB9 end code."""
    pack_hdr = bytes.fromhex("000001ba440004000401000003f8")  # 14 bytes, stuff=0
    m2v = b"".join(b"\x00\x00\x01\x00\x00\x0f\xff\xf8" for _ in range(num_frames))
    # PES header: start 000001e0 + length + flags(80 80) + hlen(5) + 5B PTS
    pes_hdr_tail = b"\x80\x80\x05\x21\x00\x01\x00\x01"
    pes_body = pes_hdr_tail + m2v
    e0_pkt = b"\x00\x00\x01\xe0" + struct.pack(">H", len(pes_body)) + pes_body
    return pack_hdr + e0_pkt + b"\x00\x00\x01\xb9"


def _dir_rec(file_id: bytes, lba: int, size: int, flags: int = 0) -> bytes:
    rec_len = 33 + len(file_id)
    if rec_len % 2:
        rec_len += 1
    buf = bytearray(rec_len)
    buf[0] = rec_len
    struct.pack_into("<II", buf, 2, lba, lba)
    struct.pack_into(">I", buf, 6, lba)
    struct.pack_into("<I", buf, 10, size)
    struct.pack_into(">I", buf, 14, size)
    buf[25] = flags
    buf[28:32] = struct.pack("<HH", 1, 1)
    buf[32] = len(file_id)
    buf[33 : 33 + len(file_id)] = file_id
    return bytes(buf)


def _dir_sector(entries: list[tuple[bytes, int, int, int]]) -> bytes:
    sec = bytearray(SECTOR)
    pos = 0
    for fid, lba, sz, flg in entries:
        r = _dir_rec(fid, lba, sz, flg)
        sec[pos : pos + len(r)] = r
        pos += len(r)
    return bytes(sec)


def _pvd(vol_secs: int, root_lba: int, root_sz: int) -> bytes:
    p = bytearray(SECTOR)
    p[0] = 1
    p[1:6] = b"CD001"
    p[6] = 1
    struct.pack_into("<I", p, 80, vol_secs)
    struct.pack_into(">I", p, 84, vol_secs)
    struct.pack_into("<HH", p, 128, SECTOR, SECTOR)
    rr = _dir_rec(b"\x00", root_lba, root_sz, 0x02)
    p[156 : 156 + len(rr)] = rr
    return bytes(p)


def _toc_rec(name: str, pak: int, size: int, sector: int) -> bytes:
    buf = bytearray(24)
    raw = name.encode("ascii")
    buf[: len(raw)] = raw
    struct.pack_into("<III", buf, 12, pak, size, sector)
    return bytes(buf)


class TestExtractAudioAudit(unittest.TestCase):
    def test_count_picture_start_codes_across_boundaries(self) -> None:
        # Case 1: split 00 00 | 01 00 across 2 PES chunks
        tail = b""
        c1, tail = extract_audio_audit.count_picture_start_codes(tail, b"\xaa\xbb\x00\x00")
        self.assertEqual(c1, 0)
        c2, tail = extract_audio_audit.count_picture_start_codes(tail, b"\x01\x00\x11\x22\x00")
        self.assertEqual(c2, 1)

        # Case 2: split 00 | 00 01 00 immediately afterward, no double-count
        c3, tail = extract_audio_audit.count_picture_start_codes(tail, b"\x00\x01\x00\xff")
        self.assertEqual(c3, 1)

        # Case 3: trailing bytes that shouldn't trigger false count on next chunk
        c4, _ = extract_audio_audit.count_picture_start_codes(tail, b"\x00\x00\x02")
        self.assertEqual(c4, 0)

    def test_real_semo01_extraction(self) -> None:
        if not REAL_SEMO01.is_file():
            self.skipTest("Real SEMO01.PSS not present")
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            with REAL_SEMO01.open("rb") as fh:
                total = REAL_SEMO01.stat().st_size

                def read_chunk(off: int, ln: int) -> bytes:
                    fh.seek(off)
                    return fh.read(ln)

                info = extract_audio_audit.extract_pss_stream(read_chunk, total, t / "SEMO01")

            self.assertEqual(info["frame_count"], 1432)
            self.assertEqual(info["sshd_type"], 1)
            self.assertEqual(info["sshd_rate"], 48000)
            self.assertEqual(info["sshd_channels"], 2)
            self.assertEqual(info["sshd_interleave"], 512)
            self.assertEqual(info["audio_file"], "SEMO01.mp3")
            mp3_path = t / "SEMO01.mp3"
            self.assertTrue(mp3_path.is_file() and mp3_path.stat().st_size > 10000)

            dur_str = subprocess.check_output(
                [
                    "ffprobe",
                    "-v",
                    "error",
                    "-show_entries",
                    "format=duration",
                    "-of",
                    "default=nokey=1:noprint_wrappers=1",
                    str(mp3_path),
                ],
                text=True,
            ).strip()
            dur = float(dur_str)
            self.assertGreaterEqual(dur, 47.0)
            self.assertLessEqual(dur, 48.5)

    def test_iso_audit_dual_layer_and_bonus_filter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            iso_path = t / "dual.iso"
            out_dir = t / "audit"

            layer0_secs = 128
            layer1_secs = 128
            image = bytearray((layer0_secs + layer1_secs) * SECTOR)

            sys_cnf = b"BOOT2 = cdrom0:\\SCUS_973.99;1\r\n"
            pss0 = _minimal_pss(2)
            pss_bonus = _minimal_pss(5)
            pss1 = _minimal_pss(3)

            toc = (
                _toc_rec("SEMO01.PSS", 0, len(pss0), 0)
                + _toc_rec("BONUS01.PSS", 0, len(pss_bonus), 2)
                + _toc_rec("SEMO10.PSS", 1, len(pss1), 1)
                + (b"\x00" * 24)
            )

            l1_base_sec = layer0_secs - 16
            root0 = _dir_sector(
                [
                    (b"\x00", 18, SECTOR, 0x02),
                    (b"\x01", 18, SECTOR, 0x02),
                    (b"SYSTEM.CNF;1", 20, len(sys_cnf), 0x00),
                    (b"GODOFWAR.TOC;1", 22, len(toc), 0x00),
                    (b"PART1.PAK;1", 24, 6 * SECTOR, 0x00),
                ]
            )
            root1 = _dir_sector(
                [
                    (b"\x00", 18, SECTOR, 0x02),
                    (b"\x01", 18, SECTOR, 0x02),
                    (b"PART2.PAK;1", 20, 4 * SECTOR, 0x00),
                ]
            )

            def put(sec_idx: int, payload: bytes) -> None:
                start = sec_idx * SECTOR
                image[start : start + len(payload)] = payload

            put(16, _pvd(layer0_secs, 18, SECTOR))
            put(18, root0)
            put(20, sys_cnf)
            put(22, toc)
            put(24 + 0, pss0)
            put(24 + 2, pss_bonus)

            put(l1_base_sec + 16, _pvd(layer1_secs, 18, SECTOR))
            put(l1_base_sec + 18, root1)
            put(l1_base_sec + 20 + 1, pss1)
            iso_path.write_bytes(image)

            meta = extract_audio_audit.run_iso_audit(iso_path, out_dir, include_bonus=False)
            self.assertTrue((out_dir / "termux_env.json").is_file())
            self.assertTrue((out_dir / "audit_meta.json").is_file())

            entries = meta["entries"]
            self.assertNotIn("BONUS01.PSS", entries)
            self.assertIn("SEMO01.PSS", entries)
            self.assertIn("SEMO10.PSS", entries)
            self.assertEqual(entries["SEMO01.PSS"]["frame_count"], 2)
            self.assertEqual(entries["SEMO01.PSS"]["pak"], 0)
            self.assertEqual(entries["SEMO10.PSS"]["frame_count"], 3)
            self.assertEqual(entries["SEMO10.PSS"]["pak"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
