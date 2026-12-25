import json
import os
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIR = REPO_ROOT / "tools"
sys.path.insert(0, str(TOOLS_DIR))
sys.path.insert(0, str(REPO_ROOT / "tests"))

import build_vag_sub_pnach  # noqa: E402
import gow_full_patch  # noqa: E402
import gow_iso_tool  # noqa: E402
import merge_vag_msgs  # noqa: E402
import mips_test_vm  # noqa: E402
import test_gow_full_patch  # noqa: E402
import update_rperm_inplace  # noqa: E402
import validate_msgs_tr  # noqa: E402

SUBS_JSON = REPO_ROOT / "subtitles" / "vag_subs_tr.json"
SBK_MAP_JSON = REPO_ROOT / "work" / "vag_audit" / "sbk_map.json"
REAL_SCUS_ELF = REPO_ROOT / "work" / "SCUS_973.99"
REAL_FONT = Path("/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf")
UNPACKED_DIR = REPO_ROOT / "work" / "wad_unpacked"
BUNDLE_4B_DIR = REPO_ROOT / "work" / "stage4b_bundle"
PNACH_PATH = REPO_ROOT / "patches" / "SCUS-97399_D6385328.pnach"


def _extract_msgs_en_from_wad(wad_path: Path) -> bytes:
    wad = wad_path.read_bytes()
    pos = wad.find(b"msgs_en.txt\x00")
    assert pos > 8, f"msgs_en.txt tag not found in {wad_path}"
    hdr_off = pos - 8
    assert hdr_off % 16 == 0, f"Unaligned tag header offset {hdr_off}"
    tag, size = struct.unpack_from("<II", wad, hdr_off)
    assert (tag & 0xFFFF) == 111, f"Expected tag 111 for msgs_en.txt, got {tag & 0xFFFF}"
    assert wad[hdr_off + 8 : hdr_off + 32].split(b"\x00", 1)[0] == b"msgs_en.txt"
    return wad[hdr_off + 32 : hdr_off + 32 + size]


def _simulate_load_msgs_en(payload: bytes) -> tuple[list[tuple[int, int]], list[bytes]]:
    """Exact mirror of SCUS_973.99 LoadMsgsEn (0x001B8BB8..0x001B8CA4)."""
    assert payload.endswith(b"\x00")
    nul_pos = payload.find(b"\x00")
    assert nul_pos == len(payload) - 1, f"Unexpected interior NUL at {nul_pos}"
    body = payload[:nul_pos]
    tokens = [tok for tok in body.replace(b"\r", b"\n").split(b"\n") if tok]

    cur_id = 0
    msg_index: list[tuple[int, int]] = []
    lines: list[bytes] = []
    for tok in tokens:
        if len(tok) >= 2 and tok[0] == ord("/") and tok[1] == ord("/"):
            continue
        if tok[0] == ord("*") and tok[-1] == ord("*"):
            rest = tok[1:]
            i = 0
            while i < len(rest) and rest[i] in (32, 9, 11, 12):
                i += 1
            j = i
            if j < len(rest) and rest[j] in (43, 45):
                j += 1
            while j < len(rest) and 48 <= rest[j] <= 57:
                j += 1
            cur_id = int(rest[i:j]) if (j > i and not (j == i + 1 and rest[i] in (43, 45))) else 0
            continue
        if cur_id != 0:
            msg_index.append((cur_id & 0xFFFF, len(lines) & 0xFFFF))
            cur_id = 0
        lines.append(tok)
    msg_index.append((0, len(lines) & 0xFFFF))
    return msg_index, lines


def _simulate_find_msg(msg_index: list[tuple[int, int]], key_id: int) -> int:
    """Exact mirror of SCUS_973.99 FindMsg (0x001B8CE0) + bsearch (0x0028B198)."""
    msg_count = len(msg_index) - 1
    if msg_count <= 0:
        return 0
    lo, hi = 0, msg_count
    key_u16 = key_id & 0xFFFF
    while lo < hi:
        mid = (lo + hi) >> 1
        elem_id = msg_index[mid][0]
        diff = (key_u16 - elem_id) & 0xFFFFFFFF
        if diff >= 0x80000000:
            diff -= 0x100000000
        if diff == 0:
            return (msg_index[mid + 1][1] - msg_index[mid][1]) & 0xFFFFFFFF
        if diff < 0:
            hi = mid
        else:
            lo = mid + 1
    return 0


class TestStage4BVag(unittest.TestCase):
    def test_vag_subs_tr_json_against_sbk_map_and_cp1254(self) -> None:
        subs = json.loads(SUBS_JSON.read_text(encoding="utf-8"))
        sbk_sounds = json.loads(SBK_MAP_JSON.read_text(encoding="utf-8"))["sounds"] if SBK_MAP_JSON.is_file() else None

        entries = subs["entries"]
        self.assertGreaterEqual(len(entries), 55)
        self.assertEqual(subs["entry_count"], len(entries))
        self.assertEqual(subs["snd_count"], sum(len(e["snd_names"]) for e in entries))

        entry_ids = {int(e["msg_id"]) for e in entries}
        for spam_id in (4000, 4001, 4003, 4004, 4005, 4006, 4007, 4008, 4009, 4014, 4017, 4022, 4023, 4025, 4033, 4034, 4042, 4066):
            self.assertNotIn(spam_id, entry_ids, f"Spam/ambient entry *{spam_id}* should be removed")

        seen_snds: set[str] = set()
        seen_hashes: set[int] = set()
        prev_id = 3999
        for entry in entries:
            msg_id = int(entry["msg_id"])
            self.assertGreater(msg_id, prev_id)
            self.assertLessEqual(msg_id, 65535)
            prev_id = msg_id
            self.assertGreater(float(entry["page_dur_sec"]), 0.0)
            self.assertIn("one_shot", entry)
            self.assertIsInstance(entry["one_shot"], bool)

            pages = entry["tr_pages"]
            self.assertTrue(1 <= len(pages) <= 4)
            for page in pages:
                self.assertTrue(1 <= len(page) <= 3)
                for line in page:
                    self.assertLessEqual(len(line), 52)
                    enc = line.encode("cp1254", errors="strict")
                    for b in enc:
                        if b >= 0x80:
                            self.assertIn(b, validate_msgs_tr.ALLOWED_HIGH_BYTES)

            for sname in entry["snd_names"]:
                if sbk_sounds is not None:
                    self.assertIn(sname, sbk_sounds, f"Unknown SND_* in vag_subs_tr.json: {sname}")
                self.assertNotIn(sname, seen_snds)
                seen_snds.add(sname)
                h = build_vag_sub_pnach.hash_00175780(sname)
                self.assertNotEqual(h, 0)
                self.assertNotIn(h, seen_hashes)
                seen_hashes.add(h)

        # Spot-check curated fixes
        by_id = {int(e["msg_id"]): e for e in entries}
        self.assertEqual(len(by_id[4027]["tr_pages"]), 4)
        self.assertEqual(float(by_id[4027]["page_dur_sec"]), 4.5)
        self.assertEqual(by_id[4043]["speaker"], "Oracle of Athens")

    def test_merged_msgs_en_within_native_scus_caps(self) -> None:
        if not (UNPACKED_DIR / "msgs_en.txt").is_file():
            self.skipTest("Local work/wad_unpacked/msgs_en.txt not present")
        subs = json.loads(SUBS_JSON.read_text(encoding="utf-8"))
        orig_entries = validate_msgs_tr.parse_entries(
            (UNPACKED_DIR / "msgs_en.txt").read_bytes().rstrip(b"\x00").decode("cp1252")
        )
        base_entries = validate_msgs_tr.parse_entries(
            (UNPACKED_DIR / "msgs_tr_base_utf8.txt").read_text(encoding="utf-8")
        )
        self.assertEqual([e[0] for e in orig_entries], [e[0] for e in base_entries])

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            out_utf8 = td / "msgs_tr_utf8.txt"
            out_cp1254 = td / "msgs_tr_cp1254.txt"
            total_ids, parsed_lines, cp_bytes = merge_vag_msgs.merge_and_encode(
                UNPACKED_DIR / "msgs_en.txt",
                UNPACKED_DIR / "msgs_tr_base_utf8.txt",
                SUBS_JSON,
                out_utf8,
                out_cp1254,
            )
            self.assertEqual(total_ids, len(orig_entries) + len(subs["entries"]))
            self.assertLessEqual(total_ids, validate_msgs_tr.NATIVE_MAX_IDS)
            self.assertLessEqual(parsed_lines, validate_msgs_tr.NATIVE_MAX_PARSED_LINES)
            self.assertGreater(cp_bytes, 36553)
            self.assertEqual(out_cp1254.read_bytes(), (UNPACKED_DIR / "msgs_tr_cp1254.txt").read_bytes())

    def test_real_rperm_wad_msgs_en_loadmsgs_and_bsearch(self) -> None:
        wad_path = BUNDLE_4B_DIR / "R_PERM.WAD"
        if not wad_path.is_file():
            self.skipTest("Local work/stage4b_bundle/R_PERM.WAD not present")
        self.assertTrue(wad_path.is_file())
        extracted = _extract_msgs_en_from_wad(wad_path)
        self.assertEqual(extracted, (UNPACKED_DIR / "msgs_tr_cp1254.txt").read_bytes())

        msg_index, lines = _simulate_load_msgs_en(extracted)
        msg_count = len(msg_index) - 1
        self.assertEqual(msg_index[-1], (0, len(lines)))
        self.assertLessEqual(msg_count, validate_msgs_tr.NATIVE_MAX_IDS)
        self.assertLessEqual(len(lines), validate_msgs_tr.NATIVE_MAX_PARSED_LINES)

        for i in range(msg_count - 1):
            self.assertLess(msg_index[i][0], msg_index[i + 1][0], f"Non-ascending msg ID at {i}")

        for i in range(msg_count):
            mid = msg_index[i][0]
            self.assertGreaterEqual(_simulate_find_msg(msg_index, mid), 1, f"bsearch failed for *{mid}*")

        subs = json.loads(SUBS_JSON.read_text(encoding="utf-8"))
        for entry in subs["entries"]:
            self.assertGreaterEqual(_simulate_find_msg(msg_index, int(entry["msg_id"])), 1)

    def test_build_vag_sub_pnach_table_encoding_and_bundle_parity(self) -> None:
        if REAL_SCUS_ELF.is_file():
            build_vag_sub_pnach.verify_elf_targets(REAL_SCUS_ELF)
        subs = json.loads(SUBS_JSON.read_text(encoding="utf-8"))
        entries = subs["entries"]

        patches = build_vag_sub_pnach.build_table_patches(entries)
        patch_map = dict(patches)

        # Hook sites must jump into static code cave before TABLE_BASE.
        self.assertEqual(patch_map[build_vag_sub_pnach.HOOK_REG_SITE], 0x0C03C000)  # jal 0x000F0000
        play_jal = patch_map[build_vag_sub_pnach.HOOK_PLAY_SITE]
        self.assertEqual(play_jal >> 26, 0x03)
        hook_play_va = (play_jal & 0x03FFFFFF) << 2
        self.assertGreater(hook_play_va, build_vag_sub_pnach.CODE_CAVE_BASE)
        self.assertLess(hook_play_va, build_vag_sub_pnach.TABLE_BASE)

        # Zero patches may target mutable runtime RAM [0x000F8000, 0x00100000).
        for addr, _w in patches:
            self.assertFalse(0x000F8000 <= addr < 0x00100000, f"Forbidden mutable address 0x{addr:08X}")

        code_words = [
            (a, w) for a, w in patches if build_vag_sub_pnach.CODE_CAVE_BASE <= a < build_vag_sub_pnach.TABLE_BASE
        ]
        table_words = [
            (a, w)
            for a, w in patches
            if build_vag_sub_pnach.TABLE_BASE <= a < build_vag_sub_pnach.TABLE_RING_BASE
        ]
        self.assertTrue(code_words)
        self.assertTrue(table_words)

        # Required native JAL targets (SoundMap_Insert, HASH_00175780, Sound_Attach, FindMsg, HUD_ShowMessage)
        jals = [((w & 0x03FFFFFF) << 2) for _a, w in code_words if (w >> 26) == 0x03]
        self.assertEqual(set(jals), {0x00175B38, 0x00175780, 0x00173798, 0x001B8CE0, 0x001B8DF0})

        # FindMsg guard must execute inside hook_play strictly before HUD_ShowMessage.
        play_jals = [(a, (w & 0x03FFFFFF) << 2) for a, w in code_words if a >= hook_play_va and (w >> 26) == 0x03]
        find_msg_addr = next(a for a, tgt in play_jals if tgt == build_vag_sub_pnach.TARGET_FIND_MSG)
        hud_show_addr = next(a for a, tgt in play_jals if tgt == build_vag_sub_pnach.TARGET_HUD_SHOW_MESSAGE)
        self.assertLess(find_msg_addr, hud_show_addr)

        # Ensure t8 = TABLE_RING_CURSOR (0x000F8800) is explicitly reloaded AFTER jal 0x00175780.
        jal_hash_addr = next(a for a, w in code_words if w == build_vag_sub_pnach.encode_j_type(0x03, 0x00175780))
        post_hash_code = [(a, w) for a, w in code_words if jal_hash_addr < a < hook_play_va]
        lui_t8 = (0x0F << 26) | (24 << 16) | 0x000F
        ori_t8 = (0x0D << 26) | (24 << 21) | (24 << 16) | 0x8800
        self.assertIn(lui_t8, [w for _a, w in post_hash_code])
        self.assertIn(ori_t8, [w for _a, w in post_hash_code])

        # Verify table terminates with null sentinel (0, 0, 0), exact row count, and trimmed *4078* duration.
        expected_rows = build_vag_sub_pnach.encode_table_rows(entries)
        self.assertEqual(len(table_words), (len(expected_rows) + 1) * 3)
        self.assertEqual([w for _a, w in table_words[-3:]], [0, 0, 0])

        entry_4078 = next(e for e in entries if int(e["msg_id"]) == 4078)
        self.assertEqual(entry_4078["snd_names"], ["SND_HL_A07HL02"])
        self.assertLessEqual(float(entry_4078["page_dur_sec"]), 4.5)
        h_4078 = build_vag_sub_pnach.hash_00175780("SND_HL_A07HL02")
        self.assertIn(
            (h_4078, 4078 | build_vag_sub_pnach.ONE_SHOT_FLAG_BIT, 0x40866666),
            expected_rows,
        )

        # Exact parity with delivered SCUS-97399_D6385328.pnach
        rendered = build_vag_sub_pnach.format_pnach(
            patches,
            section="GoW TR Oyun Ici Altyazi",
            description=f"Oyun ici gercek zamanli konusmalar (.VAG/SBK) icin {len(entries)} Turkce altyazi",
        )
        bundle_pnach = PNACH_PATH if PNACH_PATH.is_file() else (BUNDLE_4B_DIR / "SCUS-97399_D6385328.pnach")
        self.assertTrue(bundle_pnach.is_file())
        self.assertEqual(rendered, bundle_pnach.read_text(encoding="utf-8"))
        self.assertNotIn("patch=1,EE,000F8", rendered)

    def test_update_rperm_inplace_on_synthetic_patched_iso(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            orig_iso = td / "God of War (USA).iso"
            tr_iso = td / "God of War (USA) [TR].iso"
            work_dir = td / "work"
            bundle_dir = td / "bundle"
            (bundle_dir / "fonts").mkdir(parents=True)
            (bundle_dir / "srts").mkdir(parents=True)
            shutil.copy2(REAL_FONT, bundle_dir / "fonts" / "NotoSans-Bold.ttf")

            # Use a high-bitrate L0 cutscene so natural compression yields plenty of trailing slack,
            # plus a second L0 cutscene so run_full_patch can relocate both R_PERM.WAD and R_SHELL.WAD.
            (td / "m1").mkdir()
            (td / "m2").mkdir()
            (td / "m3").mkdir()
            semo02_pss = test_gow_full_patch._make_synthetic_pss(td / "m1", duration_frames=45, bitrate_k=7000)
            a01mp02_pss = test_gow_full_patch._make_synthetic_pss(td / "m2", duration_frames=30, bitrate_k=2600)
            semo04_pss = test_gow_full_patch._make_synthetic_pss(td / "m3", duration_frames=24, bitrate_k=2000)

            orig_perm = b"PERM_ORIG" + b"\x11" * 4087
            orig_shell = b"SHELL_ORIG" + b"\x22" * 4086
            test_gow_full_patch._build_dual_layer_test_iso(
                orig_iso,
                layer0_blobs=[
                    ("R_PERM.WAD", orig_perm),
                    ("SEMO02.PSS", semo02_pss),
                    ("R_SHELL.WAD", orig_shell),
                    ("A01MP02.PSS", a01mp02_pss),
                ],
                layer1_blobs=[
                    ("SEMO04.PSS", semo04_pss),
                ],
            )

            stage3_perm = b"PERM_STAGE3" + b"\xaa" * 16373
            stage3_shell = b"SHELL_STAGE3" + b"\xbb" * 8180
            (bundle_dir / "R_PERM.WAD").write_bytes(stage3_perm)
            (bundle_dir / "R_SHELL.WAD").write_bytes(stage3_shell)
            for stem in ("semo02", "a01mp02", "semo04"):
                (bundle_dir / "srts" / f"{stem}.srt").write_text(
                    "1\n00:00:00,100 --> 00:00:00,800\nDeneme alt yazısı\n",
                    encoding="utf-8",
                )

            old_fc = os.environ.get("FONTCONFIG_FILE")
            os.environ["FONTCONFIG_FILE"] = "/dev/null"
            try:
                gow_full_patch.run_full_patch(orig_iso, tr_iso, bundle_dir, work_dir, cleanup=True)
            finally:
                if old_fc is None:
                    os.environ.pop("FONTCONFIG_FILE", None)
                else:
                    os.environ["FONTCONFIG_FILE"] = old_fc

            # Capture pre-update PSS hashes from patched ISO
            before_dir = td / "before"
            gow_iso_tool.main(
                ["extract", str(tr_iso), "--out", str(before_dir), "--files", "SEMO02.PSS,A01MP02.PSS,SEMO04.PSS,R_SHELL.WAD"]
            )

            # Safety guards: must refuse unmodified source ISO or PS2_Yedek paths
            staged_grown_perm = td / "R_PERM_GROWN.WAD"
            staged_grown_perm.write_bytes(stage3_perm + b"\xcd" * 16384)  # +16 KiB growth

            with self.assertRaises(ValueError):
                update_rperm_inplace.update_rperm_inplace(orig_iso, staged_grown_perm)
            yedek_dir = td / "PS2_Yedek"
            yedek_dir.mkdir()
            fake_yedek_iso = yedek_dir / "copy.iso"
            fake_yedek_iso.write_bytes(b"0")
            with self.assertRaises(ValueError):
                update_rperm_inplace.update_rperm_inplace(fake_yedek_iso, staged_grown_perm)

            # Reject oversized R_PERM exceeding neighbor slack
            oversized_perm = td / "R_PERM_HUGE.WAD"
            oversized_perm.write_bytes(b"HUGE" * 500000)
            with self.assertRaises(RuntimeError):
                update_rperm_inplace.update_rperm_inplace(tr_iso, oversized_perm)

            # Apply in-place +16 KiB R_PERM.WAD update
            report = update_rperm_inplace.update_rperm_inplace(tr_iso, staged_grown_perm)
            self.assertEqual(report["new_size"], len(staged_grown_perm.read_bytes()))

            # Re-extract all files and confirm R_PERM updated while PSS & R_SHELL are byte-identical
            after_dir = td / "after"
            gow_iso_tool.main(
                [
                    "extract",
                    str(tr_iso),
                    "--out",
                    str(after_dir),
                    "--files",
                    "R_PERM.WAD,SEMO02.PSS,A01MP02.PSS,SEMO04.PSS,R_SHELL.WAD",
                ]
            )
            self.assertEqual((after_dir / "R_PERM.WAD").read_bytes(), staged_grown_perm.read_bytes())
            self.assertEqual((after_dir / "SEMO02.PSS").read_bytes(), (before_dir / "SEMO02.PSS").read_bytes())
            self.assertEqual((after_dir / "A01MP02.PSS").read_bytes(), (before_dir / "A01MP02.PSS").read_bytes())
            self.assertEqual((after_dir / "SEMO04.PSS").read_bytes(), (before_dir / "SEMO04.PSS").read_bytes())
            self.assertEqual((after_dir / "R_SHELL.WAD").read_bytes(), (before_dir / "R_SHELL.WAD").read_bytes())

            # Verify all PAK 0 spans in GODOFWAR.TOC remain strictly disjoint
            with tr_iso.open("rb") as fh:
                _layout, _tf, _tb, toc_entries, _sf, _sb = gow_iso_tool._load_core_metadata(fh, tr_iso.stat().st_size)
            pak0_spans = sorted(
                (e.sector, e.sector + e.allocated_bytes // gow_iso_tool.SECTOR_SIZE, e.name)
                for e in toc_entries
                if e.pak == 0
            )
            for idx in range(len(pak0_spans) - 1):
                self.assertLessEqual(pak0_spans[idx][1], pak0_spans[idx + 1][0])

    def _create_real_vm(self, *, dirty_ring: bool = True, stale_savestate: bool = False) -> dict[str, object]:
        pnach_path = PNACH_PATH if PNACH_PATH.is_file() else (BUNDLE_4B_DIR / "SCUS-97399_D6385328.pnach")
        pnach_text = pnach_path.read_text(encoding="utf-8")
        rperm_path = BUNDLE_4B_DIR / "R_PERM.WAD"
        if rperm_path.is_file():
            msg_index, _lines = _simulate_load_msgs_en(_extract_msgs_en_from_wad(rperm_path))
        else:
            entries = json.loads(SUBS_JSON.read_text(encoding="utf-8"))["entries"]
            msg_index = [(int(e["msg_id"]), i) for i, e in enumerate(entries)] + [(0, len(entries))]

        vm = mips_test_vm.MipsTestVM()
        if dirty_ring:
            vm.write_bytes(0x000F8000, b"\xCC" * 0x808, enforce_protection=False)
        vm.load_pnach(pnach_text)
        vm.protect_range(build_vag_sub_pnach.CODE_CAVE_BASE, build_vag_sub_pnach.TABLE_RING_BASE)

        hud_addr = vm.alloc_bytes(b"\x00" * 6144)
        vm.write_u32(0x0029CB94, hud_addr)

        state: dict[str, object] = {
            "vm": vm,
            "hud": hud_addr,
            "hook_reg": vm.decode_jal(build_vag_sub_pnach.HOOK_REG_SITE),
            "hook_play": vm.decode_jal(build_vag_sub_pnach.HOOK_PLAY_SITE),
            "attach_ok": True,
            "stale_savestate": stale_savestate,
            "hud_calls": [],
            "insert_calls": [],
            "attach_calls": [],
        }

        def stub_insert(m: mips_test_vm.MipsTestVM) -> int:
            name_ptr = m.gpr[5] & mips_test_vm.MASK32
            name = m.read_cstr(name_ptr) if name_ptr else ""
            state["insert_calls"].append((m.gpr[4] & mips_test_vm.MASK32, name, m.gpr[6] & mips_test_vm.MASK32))
            return 0x80ABCDEF

        def stub_hash(m: mips_test_vm.MipsTestVM) -> int:
            s = m.read_cstr(m.gpr[4] & mips_test_vm.MASK32)
            return build_vag_sub_pnach.hash_00175780(s)

        def stub_attach(m: mips_test_vm.MipsTestVM) -> int:
            voice = m.gpr[4] & mips_test_vm.MASK32
            sdef = m.gpr[5] & mips_test_vm.MASK32
            state["attach_calls"].append((voice, sdef))
            if voice:
                if state["attach_ok"]:
                    m.write_u8(voice + 24, 1)
                else:
                    m.write_u8(voice + 24, 0)
                    m.write_u32(voice + 28, 0xFFFFFFFF)
            return 0x81234567

        def stub_find_msg(m: mips_test_vm.MipsTestVM) -> int:
            mid = m.gpr[4] & 0xFFFF
            out_ptr = m.gpr[5] & mips_test_vm.MASK32
            assert out_ptr == 0, f"Expected NULL out_ptr in FindMsg guard, got 0x{out_ptr:08X}"
            if state["stale_savestate"] and mid >= 4000:
                return 0
            return _simulate_find_msg(msg_index, mid)

        def stub_hud_show(m: mips_test_vm.MipsTestVM) -> int:
            g_hud = m.gpr[4] & mips_test_vm.MASK32
            mid = m.gpr[5] & mips_test_vm.MASK32
            dur = mips_test_vm.f32_from_bits(m.fpr[12])
            assert m.read_u32(g_hud + 5448) == 0
            assert m.read_u32(g_hud + 5456) == 0
            state["hud_calls"].append((g_hud, mid, dur))
            m.write_u32(g_hud + 5416, mid)
            m.write_u32(g_hud + 5436, m.fpr[12])
            m.write_u32(g_hud + 5428, 0)
            m.write_u32(g_hud + 5440, 0)
            m.write_u32(g_hud + 5460, 0)
            return 1

        vm.stubs[build_vag_sub_pnach.TARGET_SOUNDMAP_INSERT] = stub_insert
        vm.stubs[build_vag_sub_pnach.TARGET_HASH_STR] = stub_hash
        vm.stubs[build_vag_sub_pnach.TARGET_SOUND_ATTACH] = stub_attach
        vm.stubs[build_vag_sub_pnach.TARGET_FIND_MSG] = stub_find_msg
        vm.stubs[build_vag_sub_pnach.TARGET_HUD_SHOW_MESSAGE] = stub_hud_show

        def reg_sound(name: str, *, type_id: int = 1, name_hash: int = 0) -> int:
            sdef = vm.alloc_bytes(struct.pack("<HHII", 0, 0xE000 | type_id, 0, name_hash) + b"\x00" * 4)
            nptr = vm.alloc_cstr(name)
            ret = vm.call(state["hook_reg"], a0=0x00500000, a1=nptr, a2=sdef)
            assert ret == mips_test_vm.sext32(0x80ABCDEF)
            return sdef

        def play_sound(sdef: int, *, clear_hud: bool = True) -> int:
            if clear_hud and vm.read_u32(0x0029CB94):
                vm.write_u32(hud_addr + 5416, 0)
            voice = vm.alloc_bytes(b"\x00" * 64)
            ret = vm.call(state["hook_play"], a0=voice, a1=sdef)
            assert ret == mips_test_vm.sext32(0x81234567)
            return voice

        state["reg"] = reg_sound
        state["play"] = play_sound
        return state

    def test_vm_exhaustive_all_63_voices_and_abi_preservation(self) -> None:
        subs = json.loads(SUBS_JSON.read_text(encoding="utf-8"))["entries"]
        h = self._create_real_vm(dirty_ring=True)
        vm: mips_test_vm.MipsTestVM = h["vm"]  # type: ignore[assignment]

        # Dirty cursor must be initialized on first hook_reg call to TRV3 (0x54525633).
        sdef_first = h["reg"](subs[0]["snd_names"][0])  # type: ignore[operator]
        self.assertEqual(vm.read_u32(build_vag_sub_pnach.TABLE_RING_MAGIC_ADDR), build_vag_sub_pnach.TABLE_RING_MAGIC)
        h["play"](sdef_first)  # type: ignore[operator]
        self.assertEqual(len(h["hud_calls"]), 1)  # type: ignore[arg-type]
        h["hud_calls"].clear()  # type: ignore[attr-defined]

        # Test ALL 63 SND_* aliases (lowercase variant on every odd index to verify case-folding)
        for idx, entry in enumerate(subs):
            expected_id = int(entry["msg_id"])
            expected_dur = float(entry["page_dur_sec"])
            for sname in entry["snd_names"]:
                reg_name = sname.lower() if (idx % 2 == 1) else sname
                sdef = h["reg"](reg_name)  # type: ignore[operator]
                h["play"](sdef)  # type: ignore[operator]
                calls = h["hud_calls"]  # type: ignore[assignment]
                self.assertEqual(len(calls), 1, f"Missing HUD dispatch for {sname}")
                self.assertEqual(calls[0][0], h["hud"])
                self.assertEqual(calls[0][1], expected_id)
                self.assertAlmostEqual(calls[0][2], expected_dur, places=5)
                calls.clear()

        # Verify NULL safety on name_ptr / sounddef_ptr / voice
        self.assertEqual(vm.call(h["hook_reg"], a0=1, a1=0, a2=0x00810000), mips_test_vm.sext32(0x80ABCDEF))  # type: ignore[arg-type]
        self.assertEqual(vm.call(h["hook_reg"], a0=1, a1=vm.alloc_cstr("SND_HL_A01HL03"), a2=0), mips_test_vm.sext32(0x80ABCDEF))  # type: ignore[arg-type]
        self.assertEqual(vm.call(h["hook_play"], a0=0, a1=sdef_first), mips_test_vm.sext32(0x81234567))  # type: ignore[arg-type]
        self.assertEqual(vm.call(h["hook_play"], a0=vm.alloc_bytes(b"\x00" * 64), a1=0), mips_test_vm.sext32(0x81234567))  # type: ignore[arg-type]
        self.assertEqual(h["hud_calls"], [])

    def test_vm_one_shot_spam_suppression_and_removed_barks(self) -> None:
        h = self._create_real_vm()

        # Repeating HL/SS voices must fire ONLY ONCE per WAD load, even when played 10 times!
        for sname, expected_id in (
            ("SND_HL_A01HL03", 4002),
            ("SND_HL_A06HL02", 4028),
            ("SND_HL_P02HL06", 4065),
            ("SND_HL_A07HL02", 4078),
        ):
            sdef = h["reg"](sname)  # type: ignore[operator]
            for _ in range(10):
                h["play"](sdef)  # type: ignore[operator]
            dispatched = [c[1] for c in h["hud_calls"]]  # type: ignore[index]
            self.assertEqual(dispatched, [expected_id], f"Expected 1-shot for {sname}, got {dispatched}")
            h["hud_calls"].clear()  # type: ignore[attr-defined]

            # Re-registering same sounddef_ptr via hook_reg (level/WAD reload) resets bit 0 so it fires once more.
            vm: mips_test_vm.MipsTestVM = h["vm"]  # type: ignore[assignment]
            vm.call(h["hook_reg"], a0=0x00500000, a1=vm.alloc_cstr(sname), a2=sdef)  # type: ignore[arg-type]
            for _ in range(3):
                h["play"](sdef)  # type: ignore[operator]
            self.assertEqual([c[1] for c in h["hud_calls"]], [expected_id])  # type: ignore[index]
            h["hud_calls"].clear()  # type: ignore[attr-defined]

        # Removed spam/ambient voices must produce 0 dispatches!
        for spam_snd in (
            "SND_HL_A01HL05",
            "SND_HL_A01HL14",
            "SND_HL_A01HL14O",
            "SND_HL_A01HL14E",
            "SND_HL_A01HL14EO",
            "SND_HL_A01HL01",
            "SND_HL_A04HL10",
            "SND_HL_P02HL07",
        ):
            sdef = h["reg"](spam_snd)  # type: ignore[operator]
            h["play"](sdef)  # type: ignore[operator]
        self.assertEqual(h["hud_calls"], [])

    def test_vm_hud_guards_attach_failure_and_preserves_one_shot(self) -> None:
        h = self._create_real_vm()
        vm: mips_test_vm.MipsTestVM = h["vm"]  # type: ignore[assignment]
        hud_addr: int = h["hud"]  # type: ignore[assignment]

        sdef_aph = h["reg"]("SND_MI_A02MI99")  # type: ignore[operator]  # 4021, one_shot=False
        sdef_ath = h["reg"]("SND_MI_A02MI98")  # type: ignore[operator]  # 4020, one_shot=False
        sdef_oneshot = h["reg"]("SND_HL_A06HL02")  # type: ignore[operator]  # 4028, one_shot=True

        # 1. Active same-ID dedup
        h["play"](sdef_aph, clear_hud=False)  # type: ignore[operator]
        h["play"](sdef_aph, clear_hud=False)  # type: ignore[operator]
        self.assertEqual([c[1] for c in h["hud_calls"]], [4021])  # type: ignore[index]

        # Different custom voice (4020) replaces active 4021 cleanly
        h["play"](sdef_ath, clear_hud=False)  # type: ignore[operator]
        self.assertEqual([c[1] for c in h["hud_calls"]], [4021, 4020])  # type: ignore[index]
        h["hud_calls"].clear()  # type: ignore[attr-defined]

        # 2. Protect ALL native timed messages (< 4000) without consuming one_shot bit!
        vm.write_u32(hud_addr + 5416, 101)
        vm.write_u32(hud_addr + 5436, mips_test_vm.bits_from_f32(4.0))
        h["play"](sdef_oneshot, clear_hud=False)  # type: ignore[operator]
        self.assertEqual(h["hud_calls"], [])

        # 3. Protect active modals (dur <= 0.0f or NaN) even on ID >= 4000 without consuming one_shot
        for modal_bits in (
            mips_test_vm.bits_from_f32(0.0),
            mips_test_vm.bits_from_f32(-0.0),
            mips_test_vm.bits_from_f32(-1.0),
            0x7FC00000,  # NaN
        ):
            vm.write_u32(hud_addr + 5416, 4012)
            vm.write_u32(hud_addr + 5436, modal_bits)
            h["play"](sdef_oneshot, clear_hud=False)  # type: ignore[operator]
        self.assertEqual(h["hud_calls"], [])

        # 4. Sound_Attach failure (voice+24 == 0) suppresses without consuming one_shot
        vm.write_u32(hud_addr + 5416, 0)
        h["attach_ok"] = False
        h["play"](sdef_oneshot, clear_hud=False)  # type: ignore[operator]
        self.assertEqual(h["hud_calls"], [])

        # 5. Once unblocked & Sound_Attach succeeds, one_shot STILL fires once!
        h["attach_ok"] = True
        h["play"](sdef_oneshot, clear_hud=False)  # type: ignore[operator]
        h["play"](sdef_oneshot, clear_hud=False)  # type: ignore[operator]
        self.assertEqual([c[1] for c in h["hud_calls"]], [4028])  # type: ignore[index]

        # 6. NULL g_HUD pointer suppresses cleanly
        h["hud_calls"].clear()  # type: ignore[attr-defined]
        vm.write_u32(0x0029CB94, 0)
        h["play"](sdef_aph, clear_hud=False)  # type: ignore[operator]
        self.assertEqual(h["hud_calls"], [])

    def test_vm_hole_reuse_scrub_and_260_churn_preserves_resident_shell(self) -> None:
        h = self._create_real_vm()
        vm: mips_test_vm.MipsTestVM = h["vm"]  # type: ignore[assignment]

        # Slot 0: permanent R_SHELL boot voice (NOT dynamic type==2).
        sdef_shell = h["reg"]("SND_HL_A07HL02", type_id=1)  # type: ignore[operator]

        # Simulate 260 level loads that register a matched sound then scrub via pointer reuse.
        reused_ptrs = [vm.alloc_bytes(b"\x00" * 16) for _ in range(10)]
        for cycle in range(26):
            for p in reused_ptrs:
                n_voice = vm.alloc_cstr("SND_MI_A02MI99")
                vm.call(h["hook_reg"], a0=1, a1=n_voice, a2=p)  # type: ignore[arg-type]
                n_sfx = vm.alloc_cstr("SND_SFX_SWORDSLASH")
                vm.call(h["hook_reg"], a0=1, a1=n_sfx, a2=p)  # type: ignore[arg-type]

        # Scrubbed pointers must NEVER trigger old *4021* subtitle.
        for p in reused_ptrs:
            h["play"](p)  # type: ignore[operator]
        self.assertEqual(h["hud_calls"], [])

        # Resident slot 0 (SND_HL_A07HL02) must still survive all 260 churn registrations!
        h["play"](sdef_shell)  # type: ignore[operator]
        self.assertEqual([c[1] for c in h["hud_calls"]], [4078])  # type: ignore[index]

    def test_vm_stale_savestate_and_cold_dynamic_type2(self) -> None:
        # 1. Stale pre-4B Save State (FindMsg == 0 for >= 4000) -> 0 HUD dispatches
        h_stale = self._create_real_vm(dirty_ring=False, stale_savestate=True)
        vm_s: mips_test_vm.MipsTestVM = h_stale["vm"]  # type: ignore[assignment]
        sdef_rage = vm_s.alloc_bytes(
            struct.pack("<HHII", 0, 2, 0, build_vag_sub_pnach.hash_00175780("SND_MI_RAGEMIME")) + b"\x00" * 4
        )
        h_stale["play"](sdef_rage)  # type: ignore[operator]
        self.assertEqual(h_stale["hud_calls"], [])

        # 2. Cold ring RAM (no hook_reg yet, MAGIC != TRV3) -> dynamic type==2 still works!
        h_cold = self._create_real_vm(dirty_ring=True, stale_savestate=False)
        vm_c: mips_test_vm.MipsTestVM = h_cold["vm"]  # type: ignore[assignment]
        # Set upper bits 0xF002 to verify 0x0FFF masking
        sdef_dyn = vm_c.alloc_bytes(
            struct.pack("<HHII", 0, 0xF002, 0, build_vag_sub_pnach.hash_00175780("SND_MI_RAGEMIME")) + b"\x00" * 4
        )
        h_cold["play"](sdef_dyn)  # type: ignore[operator]
        self.assertEqual(len(h_cold["hud_calls"]), 1)  # type: ignore[arg-type]
        self.assertEqual(h_cold["hud_calls"][0][1], 4077)  # type: ignore[index]
        self.assertAlmostEqual(h_cold["hud_calls"][0][2], 4.0, places=5)  # type: ignore[index]


if __name__ == "__main__":
    unittest.main()
