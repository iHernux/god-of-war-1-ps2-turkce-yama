import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIR = REPO_ROOT / "tools"
sys.path.insert(0, str(TOOLS_DIR))

import gow_full_patch  # noqa: E402
import gow_iso_tool  # noqa: E402
import gow_pss_patcher  # noqa: E402
import sanitize_all_srts  # noqa: E402

SECTOR_SIZE = gow_iso_tool.SECTOR_SIZE
REAL_SRT_DIR = REPO_ROOT / "subtitles" / "srt" / "GoW1"
REAL_AUDIT_META = REPO_ROOT / "work" / "audio_audit" / "audit_meta.json"
REAL_FONT = Path("/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf")


def _iso_dir_record(name: bytes, lba: int, size: int, *, is_dir: bool) -> bytes:
    flags = 0x02 if is_dir else 0x00
    body = (
        bytes([0, 0])  # placeholder len_dr, ext_attr_len
        + struct.pack("<I", lba)
        + struct.pack(">I", lba)
        + struct.pack("<I", size)
        + struct.pack(">I", size)
        + bytes([126, 12, 8, 2, 0, 0, 0])
        + bytes([flags, 0, 0])
        + struct.pack("<H", 1)
        + struct.pack(">H", 1)
        + bytes([len(name)])
        + name
    )
    if len(body) % 2 == 1:
        body += b"\x00"
    rec = bytes([len(body)]) + body[1:]
    assert len(rec) == rec[0]
    return rec


def _build_iso_dir_sector(entries: list[tuple[bytes, int, int, bool]], self_lba: int) -> bytes:
    buf = bytearray()
    buf.extend(_iso_dir_record(b"\x00", self_lba, SECTOR_SIZE, is_dir=True))
    buf.extend(_iso_dir_record(b"\x01", self_lba, SECTOR_SIZE, is_dir=True))
    for name, lba, size, is_dir in entries:
        buf.extend(_iso_dir_record(name, lba, size, is_dir=is_dir))
    assert len(buf) <= SECTOR_SIZE
    return bytes(buf).ljust(SECTOR_SIZE, b"\x00")


def _make_pvd(volume_sectors: int, root_lba: int) -> bytes:
    pvd = bytearray(SECTOR_SIZE)
    pvd[0] = 1
    pvd[1:6] = b"CD001"
    pvd[6] = 1
    struct.pack_into("<I", pvd, 80, volume_sectors)
    struct.pack_into(">I", pvd, 84, volume_sectors)
    pvd[156:190] = _iso_dir_record(b"\x00", root_lba, SECTOR_SIZE, is_dir=True)
    return bytes(pvd)


def _align_up(size: int) -> int:
    return ((size + SECTOR_SIZE - 1) // SECTOR_SIZE) * SECTOR_SIZE


def _make_synthetic_pss(work_dir: Path, *, duration_frames: int = 30, bitrate_k: int = 2800) -> bytes:
    m2v_path = work_dir / f"synth_{bitrate_k}.m2v"
    cmd = [
        "ffmpeg",
        "-y",
        "-v",
        "error",
        "-f",
        "lavfi",
        "-i",
        f"testsrc2=size=640x480:rate=30000/1001",
        "-frames:v",
        str(duration_frames),
        "-c:v",
        "mpeg2video",
        "-profile:v",
        "4",
        "-level:v",
        "8",
        "-pix_fmt",
        "yuv420p",
        "-g",
        "15",
        "-bf",
        "2",
        "-b:v",
        f"{bitrate_k}k",
        "-minrate",
        f"{bitrate_k}k",
        "-maxrate",
        f"{bitrate_k}k",
        "-bufsize",
        str(gow_pss_patcher.VBV_BUFFER_SIZE),
        "-f",
        "mpeg2video",
        str(m2v_path),
    ]
    subprocess.run(cmd, check=True)
    m2v = m2v_path.read_bytes()
    if not m2v.endswith(gow_pss_patcher.M2V_SEQ_END):
        m2v += gow_pss_patcher.M2V_SEQ_END

    # Minimal valid PS2 SShd + SSbd header (~4 KB)
    sshd = b"SShd" + struct.pack("<IIIIII", 24, 1, 48000, 2, 512, 0) + b"SSbd" + struct.pack("<I", 4096) + (b"\x00" * 4096)
    demux = gow_pss_patcher.DemuxedPss(
        orig_size=0,
        sys_header_bytes=bytes.fromhex("000001bb000980ba4100217fe0e706"),
        mux_rate=23840,
        first_e0_pts=8322,
        first_e0_dts=5319,
        first_bd_pts=8322,
        first_e0_extra_hdr=bytes.fromhex("1e6706"),
        e0_bytes=m2v,
        bd_bytes=sshd,
        orig_frame_count=gow_pss_patcher.count_m2v_frames(m2v),
        initial_video_slots=21,
    )
    return gow_pss_patcher.mux_pss(demux, m2v)


def _strip_first_e0_dts_keep_pts(pss_bytes: bytes) -> bytes:
    """Rewrite pack0 first 0xE0 PES header from PTS+DTS (0xC0) to PTS-only (0x80) to test fallback."""
    buf = bytearray(pss_bytes)
    e0_off = buf.find(b"\x00\x00\x01\xe0")
    assert e0_off != -1
    f2 = buf[e0_off + 7]
    hlen = buf[e0_off + 8]
    assert (f2 & 0xC0) == 0xC0 and hlen >= 10
    buf[e0_off + 7] = (f2 & 0x3F) | 0x80
    # Replace 5-byte DTS (at +14..+19) with 0xFF PES stuffing bytes so header length and payload offset stay identical.
    buf[e0_off + 14 : e0_off + 19] = b"\xff" * 5
    return bytes(buf)


def _build_dual_layer_test_iso(
    iso_path: Path,
    layer0_blobs: list[tuple[str, bytes]],
    layer1_blobs: list[tuple[str, bytes]],
) -> None:
    system_cnf = b"BOOT2 = cdrom0:\\SCUS_973.99;1\r\nVER = 1.00\r\nVMODE = NTSC\r\n"

    part1_parts: list[bytes] = []
    toc_records: list[bytes] = []
    part1_sector = 0
    for name, payload in layer0_blobs:
        padded = payload.ljust(_align_up(len(payload)), b"\x00")
        part1_parts.append(padded)
        toc_records.append(name.encode("ascii").ljust(12, b"\x00") + struct.pack("<III", 0, len(payload), part1_sector))
        part1_sector += len(padded) // SECTOR_SIZE
    part1_bytes = b"".join(part1_parts)

    part2_parts: list[bytes] = []
    part2_sector = 0
    for name, payload in layer1_blobs:
        padded = payload.ljust(_align_up(len(payload)), b"\x00")
        part2_parts.append(padded)
        toc_records.append(name.encode("ascii").ljust(12, b"\x00") + struct.pack("<III", 1, len(payload), part2_sector))
        part2_sector += len(padded) // SECTOR_SIZE
    part2_bytes = b"".join(part2_parts)

    toc_bytes = b"".join(toc_records)
    # Layer 0 layout:
    # sector 16: PVD0
    # sector 18: root dir0
    # sector 19: SYSTEM.CNF
    # sector 20..: GODOFWAR.TOC
    # followed by PART1.PAK
    root0_lba = 18
    sys_lba = 19
    toc_lba = 20
    toc_sectors = _align_up(len(toc_bytes)) // SECTOR_SIZE
    part1_lba = toc_lba + toc_sectors
    part1_sectors = len(part1_bytes) // SECTOR_SIZE
    layer0_sectors = max(64, part1_lba + part1_sectors + 4)

    # Layer 1 layout:
    # lba_rel 16 (= abs layer0_sectors): PVD1
    # lba_rel 18: root dir1
    # lba_rel 19: PART2.PAK
    layer1_base_sector = layer0_sectors - 16
    part2_rel_lba = 19
    part2_sectors = len(part2_bytes) // SECTOR_SIZE
    total_sectors = layer1_base_sector + part2_rel_lba + part2_sectors + 4

    img = bytearray(total_sectors * SECTOR_SIZE)
    pvd0 = _make_pvd(layer0_sectors, root0_lba)
    root0 = _build_iso_dir_sector(
        [
            (b"SYSTEM.CNF;1", sys_lba, len(system_cnf), False),
            (b"GODOFWAR.TOC;1", toc_lba, len(toc_bytes), False),
            (b"PART1.PAK;1", part1_lba, len(part1_bytes), False),
        ],
        root0_lba,
    )
    img[16 * SECTOR_SIZE : 17 * SECTOR_SIZE] = pvd0
    img[root0_lba * SECTOR_SIZE : (root0_lba + 1) * SECTOR_SIZE] = root0
    img[sys_lba * SECTOR_SIZE : sys_lba * SECTOR_SIZE + len(system_cnf)] = system_cnf
    img[toc_lba * SECTOR_SIZE : toc_lba * SECTOR_SIZE + len(toc_bytes)] = toc_bytes
    img[part1_lba * SECTOR_SIZE : part1_lba * SECTOR_SIZE + len(part1_bytes)] = part1_bytes

    pvd1 = _make_pvd(part2_rel_lba + part2_sectors + 4, 18)
    root1 = _build_iso_dir_sector([(b"PART2.PAK;1", part2_rel_lba, len(part2_bytes), False)], 18)
    img[layer0_sectors * SECTOR_SIZE : (layer0_sectors + 1) * SECTOR_SIZE] = pvd1
    img[(layer1_base_sector + 18) * SECTOR_SIZE : (layer1_base_sector + 19) * SECTOR_SIZE] = root1
    l1_p2_off = (layer1_base_sector + part2_rel_lba) * SECTOR_SIZE
    img[l1_p2_off : l1_p2_off + len(part2_bytes)] = part2_bytes

    iso_path.write_bytes(bytes(img))


class TestGowFullPatch(unittest.TestCase):
    def test_sanitized_gow1_srts_invariants(self) -> None:
        srt_files = sorted(REAL_SRT_DIR.glob("*.srt"))
        self.assertEqual(len(srt_files), 37)
        self.assertFalse((REAL_SRT_DIR / "satintro.srt").exists())
        self.assertTrue((REAL_SRT_DIR / "a06mp01.srt").is_file())

        meta = json.loads(REAL_AUDIT_META.read_text(encoding="utf-8"))["entries"] if REAL_AUDIT_META.is_file() else None
        for srt_path in srt_files:
            raw_bytes = srt_path.read_bytes()
            self.assertFalse(raw_bytes.startswith(b"\xef\xbb\xbf"), srt_path.name)
            self.assertNotIn(b"\r", raw_bytes, srt_path.name)
            text = raw_bytes.decode("utf-8")
            self.assertNotIn("olympos", text.lower(), srt_path.name)
            self.assertNotIn("pa çök", text.lower(), srt_path.name)
            self.assertNotRegex(text, r"(?:^|\n)ii\s", srt_path.name)

            cues = sanitize_all_srts.parse_srt(text, srt_path.name)
            pss_name = f"{srt_path.stem.upper()}.PSS"
            if meta is None:
                continue
            self.assertIn(pss_name, meta)
            max_end_ms = int((float(meta[pss_name]["video_duration_sec"]) - 0.10) * 1000)
            for idx, cue in enumerate(cues):
                self.assertLess(cue.start_ms, cue.end_ms, f"{srt_path.name} cue {idx + 1}")
                self.assertLessEqual(cue.end_ms, max_end_ms, f"{srt_path.name} cue {idx + 1}")
                if idx > 0:
                    self.assertLessEqual(cues[idx - 1].end_ms, cue.start_ms - 20, f"{srt_path.name} overlap at {idx + 1}")

        self.assertIn("Yardım et bana!", (REAL_SRT_DIR / "a06mp01.srt").read_text(encoding="utf-8"))
        self.assertIn("On yıl oldu, Athena!", (REAL_SRT_DIR / "semo02.srt").read_text(encoding="utf-8"))
        self.assertIn("Harpi'nin bir uyarı", (REAL_SRT_DIR / "semo06.srt").read_text(encoding="utf-8"))
        self.assertIn("Elveda, Spartalı.", (REAL_SRT_DIR / "semo08.srt").read_text(encoding="utf-8"))
        self.assertIn("Yine mi sen?!", (REAL_SRT_DIR / "semo08.srt").read_text(encoding="utf-8"))
        self.assertEqual(
            (REAL_SRT_DIR / "semo09.srt").read_text(encoding="utf-8").splitlines()[-1],
            "Son dersin kapıda!",
        )
        self.assertIn("Baba!", (REAL_SRT_DIR / "a07mp01.srt").read_text(encoding="utf-8"))
        self.assertIn("Olimpos'un babasının.", (REAL_SRT_DIR / "matbolt.srt").read_text(encoding="utf-8"))

    def test_pss_patcher_fonts_dir_and_dts_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            orig_pss = td / "no_dts.pss"
            pss_bytes = _make_synthetic_pss(td, duration_frames=30, bitrate_k=2400)
            no_dts_bytes = _strip_first_e0_dts_keep_pts(pss_bytes)
            orig_pss.write_bytes(no_dts_bytes)

            demux = gow_pss_patcher.demux_pss(orig_pss)
            self.assertEqual(demux.first_e0_pts, 8322)
            self.assertEqual(demux.first_e0_dts, 8322)

            fonts_dir = td / "fonts"
            fonts_dir.mkdir()
            shutil.copy2(REAL_FONT, fonts_dir / "NotoSans-Bold.ttf")
            srt_path = td / "sub.srt"
            srt_path.write_text("1\n00:00:00,100 --> 00:00:00,800\nOlimpos Şövalyesi ğüşıöç\n", encoding="utf-8")
            out_pss = td / "patched.pss"

            old_fc = os.environ.get("FONTCONFIG_FILE")
            os.environ["FONTCONFIG_FILE"] = "/dev/null"
            try:
                # Tight cap slightly smaller than orig_pss to exercise max_e0_bytes backoff cleanly
                tight_cap = _align_up(len(no_dts_bytes)) - 4096
                report = gow_pss_patcher.patch_pss_file(
                    orig_pss,
                    srt_path,
                    out_pss,
                    mode="4x3",
                    allocated_bytes=tight_cap,
                    fonts_dir=fonts_dir,
                )
            finally:
                if old_fc is None:
                    os.environ.pop("FONTCONFIG_FILE", None)
                else:
                    os.environ["FONTCONFIG_FILE"] = old_fc

            self.assertEqual(report["decoded_frames"], 30)
            self.assertLessEqual(out_pss.stat().st_size, tight_cap)

    def test_end_to_end_full_patch_resume_and_two_wad_relocation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            orig_iso = td / "orig.iso"
            out_iso = td / "patched.iso"
            work_dir = td / "work"
            bundle_dir = td / "bundle"
            (bundle_dir / "fonts").mkdir(parents=True)
            (bundle_dir / "srts").mkdir(parents=True)
            shutil.copy2(REAL_FONT, bundle_dir / "fonts" / "NotoSans-Bold.ttf")

            # Build 3 synthetic cutscenes across Layer 0 and Layer 1.
            (td / "m1").mkdir()
            (td / "m2").mkdir()
            (td / "m3").mkdir()
            semo01_pss = _make_synthetic_pss(td / "m1", duration_frames=30, bitrate_k=3000)
            a01mp02_pss = _make_synthetic_pss(td / "m2", duration_frames=30, bitrate_k=2600)
            semo04_pss = _make_synthetic_pss(td / "m3", duration_frames=24, bitrate_k=2000)

            orig_perm = b"PERM_ORIG" + b"\x11" * 4087
            orig_shell = b"SHELL_ORIG" + b"\x22" * 4086
            _build_dual_layer_test_iso(
                orig_iso,
                layer0_blobs=[
                    ("R_PERM.WAD", orig_perm),
                    ("SEMO01.PSS", semo01_pss),
                    ("R_SHELL.WAD", orig_shell),
                    ("A01MP02.PSS", a01mp02_pss),
                ],
                layer1_blobs=[
                    ("SEMO04.PSS", semo04_pss),
                ],
            )

            # Force BOTH natural-slack donor relocation AND forced bitrate-backoff donor relocation!
            # R_PERM grows modestly (20 KB -> fits natural slack of biggest Layer-0 video);
            # R_SHELL grows aggressively (120 KB -> triggers Pass-2 re-encode backoff on 2nd Layer-0 donor).
            new_perm = b"PERM_TR_V3" + b"\xaa" * 20470
            new_shell = b"SHELL_TR_V3" + b"\xbb" * 122869
            (bundle_dir / "R_PERM.WAD").write_bytes(new_perm)
            (bundle_dir / "R_SHELL.WAD").write_bytes(new_shell)
            for stem in ("semo01", "a01mp02", "semo04"):
                (bundle_dir / "srts" / f"{stem}.srt").write_text(
                    "1\n00:00:00,100 --> 00:00:00,600\nTürkçe test alt yazısı\n",
                    encoding="utf-8",
                )

            # Pre-populate out_iso with stale bytes to confirm run_full_patch replaces it safely after encoding succeeds.
            out_iso.write_bytes(b"STALE_OUT_ISO")

            # Run #1 populates .done.json resume cache and manifest.json; Run #2 reuses cache and cleans up.
            old_fc = os.environ.get("FONTCONFIG_FILE")
            os.environ["FONTCONFIG_FILE"] = "/dev/null"
            try:
                gow_full_patch.run_full_patch(orig_iso, out_iso, bundle_dir, work_dir, cleanup=False)
                self.assertEqual(len(list((work_dir / "patched").glob("*.done.json"))), 3)
                manifest = json.loads((work_dir / "patched" / "manifest.json").read_text(encoding="utf-8"))
                gow_full_patch._verify_disjoint_intervals(manifest["files"])
                gow_full_patch.run_full_patch(orig_iso, out_iso, bundle_dir, work_dir, cleanup=True)
            finally:
                if old_fc is None:
                    os.environ.pop("FONTCONFIG_FILE", None)
                else:
                    os.environ["FONTCONFIG_FILE"] = old_fc

            self.assertFalse(work_dir.exists())
            self.assertTrue(out_iso.is_file())
            self.assertEqual(out_iso.stat().st_size, orig_iso.stat().st_size)

            # Verify patched ISO by re-extracting all 5 modified entries through gow_iso_tool
            reextract = td / "reextract"
            rc = gow_iso_tool.main(
                [
                    "extract",
                    str(out_iso),
                    "--out",
                    str(reextract),
                    "--files",
                    "R_PERM.WAD,R_SHELL.WAD,SEMO01.PSS,A01MP02.PSS,SEMO04.PSS",
                ]
            )
            self.assertEqual(rc, 0)
            self.assertEqual((reextract / "R_PERM.WAD").read_bytes(), new_perm)
            self.assertEqual((reextract / "R_SHELL.WAD").read_bytes(), new_shell)

            # Both relocated WADs must be placed on Layer 0 (pak == 0), inside original Layer-0 PSS slots (not Layer 1)
            re_manifest = json.loads((reextract / "manifest.json").read_text(encoding="utf-8"))["files"]
            self.assertEqual(re_manifest["R_PERM.WAD"]["pak"], 0)
            self.assertEqual(re_manifest["R_SHELL.WAD"]["pak"], 0)
            self.assertNotEqual(re_manifest["R_PERM.WAD"]["sector"], 0)
            self.assertNotEqual(re_manifest["R_SHELL.WAD"]["sector"], re_manifest["R_PERM.WAD"]["sector"])
            self.assertEqual(re_manifest["SEMO04.PSS"]["pak"], 1)

            # Demux original Layer-1 vs patched Layer-1 audio bytes directly to confirm audio preservation:
            orig_l1_tmp = td / "orig_semo04.pss"
            orig_l1_tmp.write_bytes(semo04_pss)
            self.assertEqual(
                gow_pss_patcher.sha256_bytes(gow_pss_patcher.demux_pss(reextract / "SEMO04.PSS").bd_bytes),
                gow_pss_patcher.sha256_bytes(gow_pss_patcher.demux_pss(orig_l1_tmp).bd_bytes),
            )

    def test_mux_pss_high_initial_video_slots_scr_invariant(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            base_pss = td / "base.pss"
            base_pss.write_bytes(_make_synthetic_pss(td, duration_frames=30, bitrate_k=2400))
            orig = gow_pss_patcher.demux_pss(base_pss)

            # Simulate SEMO09-like stream: >20 initial video slots (~8 packs) before first 0xBD audio pack.
            high_prebuf = gow_pss_patcher.DemuxedPss(
                orig_size=orig.orig_size,
                sys_header_bytes=orig.sys_header_bytes,
                mux_rate=orig.mux_rate,
                first_e0_pts=11428,
                first_e0_dts=8425,
                first_bd_pts=11428,
                first_e0_extra_hdr=orig.first_e0_extra_hdr,
                e0_bytes=orig.e0_bytes,
                bd_bytes=orig.bd_bytes,
                orig_frame_count=orig.orig_frame_count,
                initial_video_slots=30,
            )
            muxed = gow_pss_patcher.mux_pss(high_prebuf, high_prebuf.e0_bytes)
            out_pss = td / "high_prebuf_out.pss"
            out_pss.write_bytes(muxed)

            report = gow_pss_patcher.verify_patched_pss(out_pss, high_prebuf)
            self.assertEqual(report["decoded_frames"], 30)
            self.assertGreaterEqual(int(report["min_scr_margin"]), 0)


if __name__ == "__main__":
    unittest.main()
