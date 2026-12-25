#!/usr/bin/env python3
"""Unit tests for gow_pss_patcher.py (ASS styling, PES padding edge cases, and SEMO01 verification)."""

from __future__ import annotations

import struct
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tools"))
import gow_pss_patcher  # noqa: E402

SRT_SEMO01 = REPO_ROOT / "subtitles" / "srt" / "GoW1" / "semo01.srt"
EXTRACTED_DIR = REPO_ROOT / "work" / "extracted"
PATCHED_DIR = REPO_ROOT / "work" / "patched"


class TestGowPssPatcher(unittest.TestCase):
    def test_srt_to_ass_4x3_and_16x9(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ass_4x3 = t / "4x3.ass"
            ass_16x9 = t / "16x9.ass"

            gow_pss_patcher.srt_to_ass(SRT_SEMO01, ass_4x3, "4x3")
            gow_pss_patcher.srt_to_ass(SRT_SEMO01, ass_16x9, "16x9")

            txt4 = ass_4x3.read_text(encoding="utf-8")
            txt16 = ass_16x9.read_text(encoding="utf-8")

            self.assertIn("Style: Default,Noto Sans,24,", txt4)
            self.assertIn(",100,100,0,0,1,2.2,1.2,2,36,36,50,1", txt4)
            self.assertIn("Style: Default,Noto Sans,25,", txt16)
            self.assertIn(",75,100,0,0,1,2.2,1.2,2,36,36,50,1", txt16)

            self.assertEqual(txt4.count("Dialogue: "), 6)
            self.assertEqual(txt16.count("Dialogue: "), 6)
            self.assertIn("Artık umut yok.", txt16)
            self.assertIn("şampiyonuydu", txt16)
            self.assertIn("kâbusların", txt16)

    def test_build_pes_slot_padding_edge_cases(self) -> None:
        slot_size = 4096
        base_overhead = 19  # 9 + hlen(10)
        max_payload = slot_size - base_overhead

        # Leftover 1..5 bytes -> extra stuffing inside PES header (no 0xBE packet)
        for leftover in range(1, 6):
            payload = b"A" * (max_payload - leftover)
            pkt = gow_pss_patcher.build_pes_slot(0xE0, slot_size, payload, pts=9000, dts=None)
            self.assertEqual(len(pkt), slot_size)
            self.assertEqual(pkt[:4], b"\x00\x00\x01\xe0")
            pes_len = struct.unpack_from(">H", pkt, 4)[0]
            self.assertEqual(6 + pes_len, slot_size)
            self.assertEqual(pkt[8], 10 + leftover)
            self.assertNotIn(b"\x00\x00\x01\xbe", pkt)

        # Leftover >= 6 bytes -> valid 0xBE padding PES packet fills slot
        for leftover in (6, 7, 100):
            payload = b"B" * (max_payload - leftover)
            pkt = gow_pss_patcher.build_pes_slot(0xE0, slot_size, payload, pts=9000, dts=None)
            self.assertEqual(len(pkt), slot_size)
            pes_len = struct.unpack_from(">H", pkt, 4)[0]
            be_off = 6 + pes_len
            self.assertEqual(pkt[be_off : be_off + 4], b"\x00\x00\x01\xbe")
            be_len = struct.unpack_from(">H", pkt, be_off + 4)[0]
            self.assertEqual(be_off + 6 + be_len, slot_size)

        # Cannot build 0xBE smaller than 6 bytes directly
        with self.assertRaises(ValueError):
            gow_pss_patcher.build_padding_packet(5)

    def test_real_patched_semo01_outputs(self) -> None:
        orig_pss = EXTRACTED_DIR / "SEMO01.PSS"
        orig_psw = EXTRACTED_DIR / "SEMO01.PSW"
        pat_pss = PATCHED_DIR / "SEMO01.PSS"
        pat_psw = PATCHED_DIR / "SEMO01.PSW"
        if not (orig_pss.is_file() and orig_psw.is_file() and pat_pss.is_file() and pat_psw.is_file()):
            self.skipTest("Patched SEMO01 outputs not present")

        demux_pss = gow_pss_patcher.demux_pss(orig_pss)
        rep_pss = gow_pss_patcher.verify_patched_pss(pat_pss, demux_pss, allocated_bytes=31442944)
        self.assertEqual(rep_pss["decoded_frames"], 1432)
        self.assertLessEqual(rep_pss["patched_size"], demux_pss.orig_size)

        demux_psw = gow_pss_patcher.demux_pss(orig_psw)
        rep_psw = gow_pss_patcher.verify_patched_pss(pat_psw, demux_psw, allocated_bytes=31246336)
        self.assertEqual(rep_psw["decoded_frames"], 1432)
        self.assertLessEqual(rep_psw["patched_size"], demux_psw.orig_size)
        self.assertEqual(rep_pss["audio_sha256"], rep_psw["audio_sha256"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
