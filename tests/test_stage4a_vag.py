import json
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
import extract_vag_audit  # noqa: E402
import gow_iso_tool  # noqa: E402
import test_gow_full_patch  # noqa: E402

REAL_R_PERM = REPO_ROOT / "work" / "wad_extracted" / "R_PERM.WAD"
REAL_R_SHELL = REPO_ROOT / "work" / "wad_extracted" / "R_SHELL.WAD"
REAL_SCUS_ELF = REPO_ROOT / "work" / "SCUS_973.99"


def _make_fake_vagp(data_size: int = 1600, sample_rate: int = 22050, name: str = "TEST") -> bytes:
    return extract_vag_audit.wrap_vagp(b"\x11" * data_size, name, sample_rate=sample_rate)


class TestStage4AVag(unittest.TestCase):
    def test_extract_vag_audit_real_wads_and_synthetic_iso(self) -> None:
        if not (REAL_R_PERM.is_file() and REAL_R_SHELL.is_file()):
            self.skipTest("Local R_PERM.WAD / R_SHELL.WAD not present")
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            dump_dir = td / "inbank"
            perm_records = extract_vag_audit.parse_wad_sbks(REAL_R_PERM.read_bytes(), "R_PERM.WAD", dump_dir)
            shell_records = extract_vag_audit.parse_wad_sbks(REAL_R_SHELL.read_bytes(), "R_SHELL.WAD", dump_dir)

            ragemime = [r for r in perm_records if r["snd"] == "SND_MI_RAGEMIME"]
            self.assertEqual(len(ragemime), 1)
            self.assertEqual(ragemime[0]["type"], "vag")
            self.assertEqual(ragemime[0]["vag"], "RAGEMIME")

            shell_voice = [r for r in shell_records if r["snd"] == "SND_HL_A07HL02"]
            self.assertEqual(len(shell_voice), 1)
            self.assertEqual(shell_voice[0]["type"], "inbank")
            self.assertEqual(shell_voice[0]["dumped_file"], "SND_HL_A07HL02.vag")
            dumped_path = dump_dir / "SND_HL_A07HL02.vag"
            self.assertTrue(dumped_path.is_file())
            self.assertEqual(extract_vag_audit.parse_vagp_header(dumped_path.read_bytes())["magic"], "VAGp")

            # Synthetic dual-layer ISO with VAGs on both layers + R_PERM/R_SHELL WADs
            iso_path = td / "synth_vag.iso"
            out_dir = td / "audit_out"
            vag_l0 = _make_fake_vagp(data_size=1600, sample_rate=22050, name="A01HL01")
            vag_l1 = _make_fake_vagp(data_size=3200, sample_rate=44100, name="A07MI01")
            test_gow_full_patch._build_dual_layer_test_iso(
                iso_path,
                layer0_blobs=[
                    ("R_PERM.WAD", REAL_R_PERM.read_bytes()),
                    ("A01HL01.VAG", vag_l0),
                ],
                layer1_blobs=[
                    ("R_SHELL.WAD", REAL_R_SHELL.read_bytes()),
                    ("A07MI01.VAG", vag_l1),
                ],
            )
            vag_meta, sbk_summary = extract_vag_audit.extract_vag_audit(iso_path, out_dir)
            self.assertEqual(vag_meta["vag_count"], 2)
            self.assertEqual(vag_meta["entries"]["A01HL01.VAG"]["sample_rate"], 22050)
            self.assertAlmostEqual(vag_meta["entries"]["A01HL01.VAG"]["duration_sec"], (1600 / 16 * 28) / 22050, places=3)
            self.assertEqual(vag_meta["entries"]["A07MI01.VAG"]["pak"], 1)
            self.assertAlmostEqual(vag_meta["entries"]["A07MI01.VAG"]["duration_sec"], (3200 / 16 * 28) / 44100, places=3)
            self.assertIn("SND_MI_RAGEMIME", sbk_summary["sounds"])
            self.assertIn("SND_HL_A07HL02", sbk_summary["sounds"])
            self.assertTrue((out_dir / "vags" / "A01HL01.VAG").is_file())
            self.assertTrue((out_dir / "vags" / "A07MI01.VAG").is_file())

    def test_build_vag_sub_pnach_poc_encoding_and_guards(self) -> None:
        if REAL_SCUS_ELF.is_file():
            self.assertEqual(
                build_vag_sub_pnach.compute_elf_xor_crc(REAL_SCUS_ELF.read_bytes()),
                build_vag_sub_pnach.EXPECTED_ELF_CRC,
            )
            build_vag_sub_pnach.verify_elf_targets(REAL_SCUS_ELF)

        # Case-insensitive sound name hash at 0x00175780
        self.assertEqual(
            build_vag_sub_pnach.hash_00175780("snd_mi_ragemime"),
            build_vag_sub_pnach.hash_00175780("SND_MI_RAGEMIME"),
        )

        patches = build_vag_sub_pnach.build_poc_patches()
        patch_map = dict(patches)

        # Hook sites must patch 0x00172F3C and 0x00170AD0 to JAL into 0x000F0000+ code cave.
        self.assertIn(build_vag_sub_pnach.HOOK_REG_SITE, patch_map)
        self.assertIn(build_vag_sub_pnach.HOOK_PLAY_SITE, patch_map)
        self.assertEqual(patch_map[build_vag_sub_pnach.HOOK_REG_SITE], 0x0C03C000)  # jal 0x000F0000

        play_jal = patch_map[build_vag_sub_pnach.HOOK_PLAY_SITE]
        self.assertEqual(play_jal >> 26, 0x03)
        hook_play_va = (play_jal & 0x03FFFFFF) << 2
        self.assertGreater(hook_play_va, build_vag_sub_pnach.CODE_CAVE_BASE)
        self.assertLess(hook_play_va, build_vag_sub_pnach.RING_BUFFER_BASE)

        # Confirm zero patches write into mutable runtime memory [0x000F8000, 0x00100000).
        cave_words = [
            w for a, w in patches if build_vag_sub_pnach.CODE_CAVE_BASE <= a < build_vag_sub_pnach.RING_BUFFER_BASE
        ]
        for a, _w in patches:
            self.assertFalse(0x000F8000 <= a < 0x00100000, f"Forbidden mutable address 0x{a:08X}")

        # Verify expected calls, g_HUD base (0x0029CB94 = 0x002A << 16 + -13420), and IEEE-754 4.0f (0x4080)
        jals = {((w & 0x03FFFFFF) << 2) for w in cave_words if (w >> 26) == 0x03}
        self.assertEqual(jals, {0x00175B38, 0x00173798, 0x001B8DF0})
        self.assertIn(0x3C08002A, cave_words)  # lui t0, 0x002A
        self.assertIn(0x8D08CB94, cave_words)  # lw t0, -13420(t0)
        self.assertIn(0x3C0A4080, cave_words)  # lui t2, 0x4080 (4.0f)
        self.assertIn(0x46000834, cave_words)  # c.lt.s $f1, $f0 (modal check)

        text = build_vag_sub_pnach.format_pnach(patches)
        self.assertIn("[GoW TR Oyun Ici Altyazi (Test)]", text)
        self.assertIn("patch=1,EE,00172F3C,word,0C03C000", text)
        self.assertNotIn("patch=1,EE,000F8", text)


if __name__ == "__main__":
    unittest.main()
