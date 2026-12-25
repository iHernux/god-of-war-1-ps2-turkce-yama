#!/usr/bin/env python3
"""Assemble and verify MIPS R5900 .pnach hooks for GoW1 in-game .VAG subtitles."""

from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path

EXPECTED_ELF_CRC = 0xD6385328

HOOK_REG_SITE = 0x00172F3C
HOOK_REG_ORIG = 0x0C05D6CE  # jal 0x00175b38
TARGET_SOUNDMAP_INSERT = 0x00175B38

HOOK_PLAY_SITE = 0x00170AD0
HOOK_PLAY_ORIG = 0x0C05CDE6  # jal 0x00173798
TARGET_SOUND_ATTACH = 0x00173798

TARGET_HASH_STR = 0x00175780
TARGET_HASH_STR_ORIG = 0x80820000  # lb v0, 0(a0)

TARGET_HUD_SHOW_MESSAGE = 0x001B8DF0
TARGET_FIND_MSG = 0x001B8CE0
TARGET_FIND_MSG_ORIG = 0x27BDFFB0  # addiu sp, sp, -80
ADDR_G_HUD_HI = 0x002A
ADDR_G_HUD_LO = -13420  # 0x002A0000 - 13420 == 0x0029CB94

CODE_CAVE_BASE = 0x000F0000
TABLE_BASE = 0x000F0600
RING_BUFFER_BASE = 0x000F8000
RING_CURSOR_ADDR = 0x000F8400
RING_MAGIC_ADDR = 0x000F8404
RING_MAGIC = 0x54525631  # "TRV1"
POC_TEST_MSG_ID = 101

TABLE_RING_BASE = 0x000F8000
TABLE_RING_CURSOR = 0x000F8800
TABLE_RING_MAGIC_ADDR = 0x000F8804
TABLE_RING_MAGIC = 0x54525633  # "TRV3"
CUSTOM_MSG_ID_MIN = 4000
ONE_SHOT_FLAG_BIT = 0x00010000

REGS: dict[str, int] = {
    "zero": 0, "at": 1, "v0": 2, "v1": 3, "a0": 4, "a1": 5, "a2": 6, "a3": 7,
    "t0": 8, "t1": 9, "t2": 10, "t3": 11, "t4": 12, "t5": 13, "t6": 14, "t7": 15,
    "s0": 16, "s1": 17, "s2": 18, "s3": 19, "s4": 20, "s5": 21, "s6": 22, "s7": 23,
    "t8": 24, "t9": 25, "k0": 26, "k1": 27, "gp": 28, "sp": 29, "fp": 30, "ra": 31,
}


def compute_elf_xor_crc(elf_bytes: bytes) -> int:
    """Compute the PCSX2/ARMSX2 32-bit little-endian XOR CRC over SCUS_973.99."""
    crc = 0
    limit = len(elf_bytes) & ~3
    for (word,) in struct.iter_unpack("<I", elf_bytes[:limit]):
        crc ^= word
    return crc & 0xFFFFFFFF


def verify_elf_targets(elf_path: Path) -> None:
    """Confirm SCUS_973.99 matches expected CRC and hook-site opcodes."""
    elf = elf_path.read_bytes()
    crc = compute_elf_xor_crc(elf)
    if crc != EXPECTED_ELF_CRC:
        raise ValueError(f"ELF CRC mismatch: expected {EXPECTED_ELF_CRC:08X}, got {crc:08X}")
    for va, expected_word in (
        (HOOK_REG_SITE, HOOK_REG_ORIG),
        (HOOK_PLAY_SITE, HOOK_PLAY_ORIG),
        (TARGET_HASH_STR, TARGET_HASH_STR_ORIG),
        (TARGET_FIND_MSG, TARGET_FIND_MSG_ORIG),
    ):
        file_off = va - 0x100000 + 0x1000
        actual = struct.unpack_from("<I", elf, file_off)[0]
        if actual != expected_word:
            raise ValueError(f"Hook site 0x{va:08X} expected 0x{expected_word:08X}, got 0x{actual:08X}")


def hash_00175780(name: str) -> int:
    """Mirror GoW1's case-folding sound string hash at 0x00175780."""
    h = 0
    for b in name.encode("ascii"):
        if b == 0:
            break
        if 97 <= b <= 122:
            b -= 32
        h = (h * 127 + b) & 0xFFFFFFFF
    return h


def encode_j_type(op: int, target_va: int) -> int:
    if target_va & 3:
        raise ValueError(f"Unaligned jump target: 0x{target_va:08X}")
    return (op << 26) | ((target_va >> 2) & 0x03FFFFFF)


class MipsAsm:
    """Two-pass MIPS R5900 (EE) assembler with symbolic branch resolution."""

    def __init__(self, base_addr: int) -> None:
        self.base_addr = base_addr
        self.words: list[int] = []
        self.labels: dict[str, int] = {}
        self._fixups: list[tuple[int, str, str, int]] = []

    @property
    def pc(self) -> int:
        return self.base_addr + len(self.words) * 4

    def label(self, name: str) -> int:
        if name in self.labels:
            raise ValueError(f"Duplicate label: {name}")
        addr = self.pc
        self.labels[name] = addr
        return addr

    def emit(self, word: int) -> None:
        self.words.append(word & 0xFFFFFFFF)

    def _i_type_signed(self, op: int, rs: int, rt: int, simm: int) -> None:
        if not (-0x8000 <= simm <= 0x7FFF):
            raise ValueError(f"Signed 16-bit immediate out of range: {simm}")
        self.emit((op << 26) | (rs << 21) | (rt << 16) | (simm & 0xFFFF))

    def _i_type_unsigned(self, op: int, rs: int, rt: int, uimm: int) -> None:
        if not (0 <= uimm <= 0xFFFF):
            raise ValueError(f"Unsigned 16-bit immediate out of range: {uimm}")
        self.emit((op << 26) | (rs << 21) | (rt << 16) | (uimm & 0xFFFF))

    def _r_type(self, rs: int, rt: int, rd: int, sa: int, fn: int) -> None:
        if not (0 <= sa <= 31):
            raise ValueError(f"Shift amount out of range 0..31: {sa}")
        self.emit((rs << 21) | (rt << 16) | (rd << 11) | (sa << 6) | fn)

    def _branch(self, op: int, rs: int, rt: int, target_label: str) -> None:
        idx = len(self.words)
        self.emit(0)
        self._fixups.append((idx, "branch", target_label, (op << 26) | (rs << 21) | (rt << 16)))

    def nop(self) -> None:
        self.emit(0)

    def lui(self, rt: str, imm: int) -> None:
        self._i_type_unsigned(0x0F, 0, REGS[rt], imm)

    def ori(self, rt: str, rs: str, imm: int) -> None:
        self._i_type_unsigned(0x0D, REGS[rs], REGS[rt], imm)

    def andi(self, rt: str, rs: str, imm: int) -> None:
        self._i_type_unsigned(0x0C, REGS[rs], REGS[rt], imm)

    def addiu(self, rt: str, rs: str, simm: int) -> None:
        self._i_type_signed(0x09, REGS[rs], REGS[rt], simm)

    def sltiu(self, rt: str, rs: str, simm: int) -> None:
        self._i_type_signed(0x0B, REGS[rs], REGS[rt], simm)

    def addu(self, rd: str, rs: str, rt: str) -> None:
        self._r_type(REGS[rs], REGS[rt], REGS[rd], 0, 0x21)

    def daddu(self, rd: str, rs: str, rt: str) -> None:
        self._r_type(REGS[rs], REGS[rt], REGS[rd], 0, 0x2D)

    def sll(self, rd: str, rt: str, sa: int) -> None:
        self._r_type(0, REGS[rt], REGS[rd], sa, 0x00)

    def srl(self, rd: str, rt: str, sa: int) -> None:
        self._r_type(0, REGS[rt], REGS[rd], sa, 0x02)

    def lw(self, rt: str, offset: int, rs: str) -> None:
        self._i_type_signed(0x23, REGS[rs], REGS[rt], offset)

    def sw(self, rt: str, offset: int, rs: str) -> None:
        self._i_type_signed(0x2B, REGS[rs], REGS[rt], offset)

    def lbu(self, rt: str, offset: int, rs: str) -> None:
        self._i_type_signed(0x24, REGS[rs], REGS[rt], offset)

    def lhu(self, rt: str, offset: int, rs: str) -> None:
        self._i_type_signed(0x25, REGS[rs], REGS[rt], offset)

    def sh(self, rt: str, offset: int, rs: str) -> None:
        self._i_type_signed(0x29, REGS[rs], REGS[rt], offset)

    def ld(self, rt: str, offset: int, rs: str) -> None:
        self._i_type_signed(0x37, REGS[rs], REGS[rt], offset)

    def sd(self, rt: str, offset: int, rs: str) -> None:
        self._i_type_signed(0x3F, REGS[rs], REGS[rt], offset)

    def lwc1(self, ft: int, offset: int, rs: str) -> None:
        if not (0 <= ft <= 31):
            raise ValueError(f"FPR out of range 0..31: {ft}")
        self._i_type_signed(0x31, REGS[rs], ft, offset)

    def mtc1(self, rt: str, fs: int) -> None:
        if not (0 <= fs <= 31):
            raise ValueError(f"FPR out of range 0..31: {fs}")
        self.emit((0x11 << 26) | (0x04 << 21) | (REGS[rt] << 16) | (fs << 11))

    def c_lt_s(self, fs: int, ft: int) -> None:
        if not (0 <= fs <= 31 and 0 <= ft <= 31):
            raise ValueError(f"FPR out of range 0..31: {fs}, {ft}")
        # Verified directly against SCUS_973.99 0x001b9244 (0x46000834 = c.lt.s $f1, $f0).
        self.emit((0x11 << 26) | (0x10 << 21) | (ft << 16) | (fs << 11) | 0x34)

    def bc1f(self, target_label: str) -> None:
        idx = len(self.words)
        self.emit(0)
        self._fixups.append((idx, "branch", target_label, (0x11 << 26) | (0x08 << 21)))

    def beq(self, rs: str, rt: str, target_label: str) -> None:
        self._branch(0x04, REGS[rs], REGS[rt], target_label)

    def bne(self, rs: str, rt: str, target_label: str) -> None:
        self._branch(0x05, REGS[rs], REGS[rt], target_label)

    def b(self, target_label: str) -> None:
        self._branch(0x04, 0, 0, target_label)

    def jal(self, target_va: int) -> None:
        self.emit(encode_j_type(0x03, target_va))

    def jr(self, rs: str) -> None:
        self._r_type(REGS[rs], 0, 0, 0, 0x08)

    def load_u32(self, rt: str, value: int) -> None:
        self.lui(rt, (value >> 16) & 0xFFFF)
        self.ori(rt, rt, value & 0xFFFF)

    def finalize(self) -> list[tuple[int, int]]:
        for idx, kind, label_name, template in self._fixups:
            if label_name not in self.labels:
                raise KeyError(f"Unresolved branch label: {label_name}")
            branch_pc = self.base_addr + idx * 4
            target_va = self.labels[label_name]
            disp = (target_va - (branch_pc + 4)) >> 2
            if not (-0x8000 <= disp <= 0x7FFF):
                raise ValueError(f"Branch displacement out of range for {label_name}: {disp}")
            self.words[idx] = (template | (disp & 0xFFFF)) & 0xFFFFFFFF
        return [(self.base_addr + i * 4, w) for i, w in enumerate(self.words)]


def _emit_init_and_zero_guard(
    asm: MipsAsm,
    prefix: str,
    ring_base: int = RING_BUFFER_BASE,
    cursor_addr: int = RING_CURSOR_ADDR,
    magic: int = RING_MAGIC,
) -> None:
    """Verify ring-buffer init magic; zero slots + cursor if uninitialized. Leaves t8 = cursor_addr."""
    asm.load_u32("t8", cursor_addr)
    asm.lw("t0", 4, "t8")
    asm.load_u32("t1", magic)
    asm.beq("t0", "t1", f"{prefix}_init_ok")
    asm.nop()
    asm.load_u32("t2", ring_base)
    asm.label(f"{prefix}_zero_loop")
    asm.sw("zero", 0, "t2")
    asm.addiu("t2", "t2", 4)
    asm.bne("t2", "t8", f"{prefix}_zero_loop")
    asm.nop()
    asm.sw("zero", 0, "t8")
    asm.sw("t1", 4, "t8")
    asm.label(f"{prefix}_init_ok")


def _emit_scrub_ring_slots(
    asm: MipsAsm,
    ring_base: int,
    limit_reg: str = "t8",
    sounddef_reg: str = "s1",
    *,
    prefix: str = "reg",
) -> None:
    """Invalidate any stale ring slots reusing sounddef_reg across level WAD reloads."""
    asm.load_u32("t2", ring_base)
    asm.label(f"{prefix}_scrub_loop")
    asm.lw("t0", 0, "t2")
    asm.bne("t0", sounddef_reg, f"{prefix}_scrub_next")
    asm.nop()
    asm.sw("zero", 0, "t2")
    asm.sw("zero", 4, "t2")
    asm.label(f"{prefix}_scrub_next")
    asm.addiu("t2", "t2", 8)
    asm.bne("t2", limit_reg, f"{prefix}_scrub_loop")
    asm.nop()


def _emit_hud_dispatch(
    asm: MipsAsm,
    dur_reg: str,
    epilogue_label: str,
    *,
    prefix: str = "play",
    protect_native_and_dedup: bool = False,
    handle_one_shot: bool = False,
) -> None:
    """Guard g_HUD != NULL, active messages/modals, and optional one_shot before HUD_ShowMessage."""
    asm.lui("t0", ADDR_G_HUD_HI)
    asm.lw("t0", ADDR_G_HUD_LO, "t0")
    asm.beq("t0", "zero", epilogue_label)
    asm.nop()

    # Protect active modal popups (duration <= 0.0f) and optionally active native/same-ID text
    asm.lw("t1", 5416, "t0")
    asm.beq("t1", "zero", f"{prefix}_dispatch")
    asm.nop()
    if protect_native_and_dedup:
        asm.beq("t1", "a1", epilogue_label)
        asm.nop()
        asm.sltiu("t3", "t1", CUSTOM_MSG_ID_MIN)
        asm.bne("t3", "zero", epilogue_label)
        asm.nop()
    asm.lwc1(0, 5436, "t0")
    asm.mtc1("zero", 1)
    asm.c_lt_s(1, 0)
    asm.nop()
    asm.bc1f(epilogue_label)
    asm.nop()

    asm.label(f"{prefix}_dispatch")
    if handle_one_shot:
        asm.beq("s4", "zero", f"{prefix}_call_hud")
        asm.nop()
        asm.lw("t3", 4, "s2")
        asm.srl("t3", "t3", 16)
        asm.beq("t3", "zero", f"{prefix}_call_hud")
        asm.nop()
        asm.ori("t3", "s2", 1)
        asm.sw("t3", 4, "s4")
        asm.label(f"{prefix}_call_hud")
    asm.sw("zero", 5456, "t0")
    asm.sw("zero", 5448, "t0")
    asm.daddu("a0", "t0", "zero")
    asm.mtc1(dur_reg, 12)
    asm.jal(TARGET_HUD_SHOW_MESSAGE)
    asm.nop()


def build_poc_patches(base_addr: int = CODE_CAVE_BASE) -> list[tuple[int, int]]:
    """Build PoC .pnach patch list hooking SBK registration and SoundVoice playback."""
    asm = MipsAsm(base_addr)

    # HOOK_REG(a0=map, a1=name_ptr, a2=sounddef_ptr)
    hook_reg_va = asm.label("hook_reg")
    asm.addiu("sp", "sp", -48)
    asm.sd("s0", 0, "sp")
    asm.sd("s1", 8, "sp")
    asm.sd("s2", 16, "sp")
    asm.sd("ra", 32, "sp")
    asm.daddu("s0", "a1", "zero")  # s0 = name_ptr
    asm.daddu("s1", "a2", "zero")  # s1 = sounddef_ptr
    asm.jal(TARGET_SOUNDMAP_INSERT)
    asm.nop()
    asm.daddu("s2", "v0", "zero")  # preserve return value

    _emit_init_and_zero_guard(asm, "reg", RING_BUFFER_BASE, RING_CURSOR_ADDR, RING_MAGIC)

    asm.beq("s0", "zero", "reg_epilogue")
    asm.nop()
    asm.beq("s1", "zero", "reg_epilogue")
    asm.nop()

    _emit_scrub_ring_slots(asm, RING_BUFFER_BASE)

    # Match "SND_MI_" or "SND_HL_" safely byte by byte (check index 4..5 before index 6).
    for idx, ch in enumerate(b"SND_"):
        asm.lbu("t0", idx, "s0")
        asm.addiu("t1", "zero", ch)
        asm.bne("t0", "t1", "reg_epilogue")
        asm.nop()

    asm.lbu("t0", 4, "s0")
    asm.lbu("t2", 5, "s0")
    asm.addiu("t1", "zero", ord("M"))
    asm.bne("t0", "t1", "reg_check_hl")
    asm.nop()
    asm.addiu("t1", "zero", ord("I"))
    asm.beq("t2", "t1", "reg_check_sep")
    asm.nop()
    asm.b("reg_epilogue")
    asm.nop()

    asm.label("reg_check_hl")
    asm.addiu("t1", "zero", ord("H"))
    asm.bne("t0", "t1", "reg_epilogue")
    asm.nop()
    asm.addiu("t1", "zero", ord("L"))
    asm.bne("t2", "t1", "reg_epilogue")
    asm.nop()

    asm.label("reg_check_sep")
    asm.lbu("t0", 6, "s0")
    asm.addiu("t1", "zero", ord("_"))
    asm.bne("t0", "t1", "reg_epilogue")
    asm.nop()

    # Record (sounddef_ptr, msg_id=101, dur_tenths=40) into ring buffer.
    asm.lw("t0", 0, "t8")
    asm.andi("t0", "t0", 127)
    asm.sll("t1", "t0", 3)
    asm.load_u32("t2", RING_BUFFER_BASE)
    asm.addu("t2", "t2", "t1")
    asm.sw("s1", 0, "t2")
    asm.addiu("t3", "zero", POC_TEST_MSG_ID)
    asm.sh("t3", 4, "t2")
    asm.addiu("t3", "zero", 40)
    asm.sh("t3", 6, "t2")
    asm.addiu("t0", "t0", 1)
    asm.andi("t0", "t0", 127)
    asm.sw("t0", 0, "t8")

    asm.label("reg_epilogue")
    asm.daddu("v0", "s2", "zero")
    asm.ld("s0", 0, "sp")
    asm.ld("s1", 8, "sp")
    asm.ld("s2", 16, "sp")
    asm.ld("ra", 32, "sp")
    asm.jr("ra")
    asm.addiu("sp", "sp", 48)

    # HOOK_PLAY(a0=voice, a1=sounddef_ptr)
    hook_play_va = asm.label("hook_play")
    asm.addiu("sp", "sp", -32)
    asm.sd("s0", 0, "sp")
    asm.sd("s1", 8, "sp")
    asm.sd("ra", 16, "sp")
    asm.daddu("s0", "a1", "zero")  # s0 = sounddef_ptr
    asm.jal(TARGET_SOUND_ATTACH)
    asm.nop()
    asm.daddu("s1", "v0", "zero")  # preserve return value

    asm.beq("s0", "zero", "play_epilogue")
    asm.nop()
    asm.load_u32("t8", RING_CURSOR_ADDR)
    asm.lw("t0", 4, "t8")
    asm.load_u32("t1", RING_MAGIC)
    asm.bne("t0", "t1", "play_epilogue")
    asm.nop()

    asm.load_u32("t2", RING_BUFFER_BASE)
    asm.daddu("a1", "zero", "zero")
    asm.label("play_lookup_loop")
    asm.lw("t0", 0, "t2")
    asm.bne("t0", "s0", "play_lookup_next")
    asm.nop()
    asm.lhu("a1", 4, "t2")
    asm.b("play_found")
    asm.nop()
    asm.label("play_lookup_next")
    asm.addiu("t2", "t2", 8)
    asm.bne("t2", "t8", "play_lookup_loop")
    asm.nop()

    # Dynamic type==2 fallback for HUD_PlaySound("SND_MI_RAGEMIME")
    asm.lhu("t0", 2, "s0")
    asm.andi("t0", "t0", 0x0FFF)
    asm.addiu("t1", "zero", 2)
    asm.bne("t0", "t1", "play_epilogue")
    asm.nop()
    asm.lw("t0", 8, "s0")
    asm.load_u32("t1", hash_00175780("SND_MI_RAGEMIME"))
    asm.bne("t0", "t1", "play_epilogue")
    asm.nop()
    asm.addiu("a1", "zero", POC_TEST_MSG_ID)

    asm.label("play_found")
    asm.beq("a1", "zero", "play_epilogue")
    asm.nop()

    asm.lui("t2", 0x4080)  # IEEE-754 float 4.0f
    _emit_hud_dispatch(asm, "t2", "play_epilogue")

    asm.label("play_epilogue")
    asm.daddu("v0", "s1", "zero")
    asm.ld("s0", 0, "sp")
    asm.ld("s1", 8, "sp")
    asm.ld("ra", 16, "sp")
    asm.jr("ra")
    asm.addiu("sp", "sp", 32)

    cave_patches = asm.finalize()
    patches = [
        (HOOK_REG_SITE, encode_j_type(0x03, hook_reg_va)),
        (HOOK_PLAY_SITE, encode_j_type(0x03, hook_play_va)),
        *cave_patches,
    ]
    validate_patch_addresses(patches)
    return patches


def encode_table_rows(entries: list[dict[str, object]]) -> list[tuple[int, int, int]]:
    """Expand subtitle entries to unique (hash, msg_id_and_flags, page_dur_f32_bits) rows."""
    rows: list[tuple[int, int, int]] = []
    seen_hashes: dict[int, str] = {}
    for entry in entries:
        msg_id = int(entry["msg_id"])
        if not (1 <= msg_id <= 65535):
            raise ValueError(f"msg_id out of range 1..65535: {msg_id}")
        page_dur_sec = float(entry["page_dur_sec"])
        if page_dur_sec <= 0.0:
            raise ValueError(f"page_dur_sec must be > 0 for *{msg_id}*, got {page_dur_sec}")
        dur_bits = struct.unpack("<I", struct.pack("<f", page_dur_sec))[0]
        one_shot = bool(entry.get("one_shot", False))
        msg_word = msg_id | (ONE_SHOT_FLAG_BIT if one_shot else 0)
        for snd_name in entry["snd_names"]:
            snd_name_str = str(snd_name).strip()
            h = hash_00175780(snd_name_str)
            if h == 0:
                raise ValueError(f"Zero hash for {snd_name_str!r} collides with table sentinel")
            if h in seen_hashes:
                raise ValueError(
                    f"Sound hash collision 0x{h:08X} between {seen_hashes[h]!r} and {snd_name_str!r}"
                )
            seen_hashes[h] = snd_name_str
            rows.append((h, msg_word, dur_bits))
    rows.sort(key=lambda r: (r[1] & 0xFFFF, r[0]))
    return rows


def build_table_patches(
    entries: list[dict[str, object]],
    *,
    base_addr: int = CODE_CAVE_BASE,
    table_addr: int = TABLE_BASE,
) -> list[tuple[int, int]]:
    """Build full static 32-bit hash-table .pnach patch list covering all spoken SND_* voices."""
    rows = encode_table_rows(entries)
    if not rows:
        raise ValueError("Cannot build table patches with zero entries")

    asm = MipsAsm(base_addr)

    # HOOK_REG(a0=map, a1=name_ptr, a2=sounddef_ptr)
    hook_reg_va = asm.label("hook_reg")
    asm.addiu("sp", "sp", -48)
    asm.sd("s0", 0, "sp")
    asm.sd("s1", 8, "sp")
    asm.sd("s2", 16, "sp")
    asm.sd("ra", 32, "sp")
    asm.daddu("s0", "a1", "zero")  # s0 = name_ptr
    asm.daddu("s1", "a2", "zero")  # s1 = sounddef_ptr
    asm.jal(TARGET_SOUNDMAP_INSERT)
    asm.nop()
    asm.daddu("s2", "v0", "zero")  # preserve return value

    _emit_init_and_zero_guard(asm, "reg", TABLE_RING_BASE, TABLE_RING_CURSOR, TABLE_RING_MAGIC)

    asm.beq("s0", "zero", "reg_epilogue")
    asm.nop()
    asm.beq("s1", "zero", "reg_epilogue")
    asm.nop()

    _emit_scrub_ring_slots(asm, TABLE_RING_BASE, prefix="reg")

    # Compute exact case-folding sound hash via GoW1's 0x00175780(name_ptr, 0).
    # Note: jal 0x00175780 may clobber caller-saved t0..t9 (including t8).
    asm.daddu("a0", "s0", "zero")
    asm.daddu("a1", "zero", "zero")
    asm.jal(TARGET_HASH_STR)
    asm.nop()
    asm.beq("v0", "zero", "reg_epilogue")
    asm.nop()

    asm.load_u32("t3", table_addr)
    asm.label("reg_table_scan")
    asm.lw("t0", 0, "t3")
    asm.beq("t0", "zero", "reg_epilogue")
    asm.nop()
    asm.beq("t0", "v0", "reg_match")
    asm.nop()
    asm.addiu("t3", "t3", 12)
    asm.b("reg_table_scan")
    asm.nop()

    asm.label("reg_match")
    asm.load_u32("t8", TABLE_RING_CURSOR)  # reload t8 clobbered by 0x00175780
    # Hole-reuse allocation: claim first empty slot [0x000F8000, 0x000F8800) so scrubbed slots
    # don't push permanent boot-time R_SHELL slots into ring eviction.
    asm.load_u32("t2", TABLE_RING_BASE)
    asm.label("reg_find_hole")
    asm.lw("t0", 0, "t2")
    asm.beq("t0", "zero", "reg_write_slot")
    asm.nop()
    asm.addiu("t2", "t2", 8)
    asm.bne("t2", "t8", "reg_find_hole")
    asm.nop()

    # Fallback when all 256 slots are occupied: overwrite slot at cursor and advance cursor.
    asm.lw("t0", 0, "t8")
    asm.andi("t0", "t0", 255)
    asm.sll("t1", "t0", 3)
    asm.load_u32("t2", TABLE_RING_BASE)
    asm.addu("t2", "t2", "t1")
    asm.addiu("t0", "t0", 1)
    asm.andi("t0", "t0", 255)
    asm.sw("t0", 0, "t8")

    asm.label("reg_write_slot")
    asm.sw("s1", 0, "t2")
    asm.sw("t3", 4, "t2")  # aligned t3 starts with bit 0 == 0 (one_shot not yet fired)

    asm.label("reg_epilogue")
    asm.daddu("v0", "s2", "zero")
    asm.ld("s0", 0, "sp")
    asm.ld("s1", 8, "sp")
    asm.ld("s2", 16, "sp")
    asm.ld("ra", 32, "sp")
    asm.jr("ra")
    asm.addiu("sp", "sp", 48)

    # HOOK_PLAY(a0=voice, a1=sounddef_ptr)
    hook_play_va = asm.label("hook_play")
    asm.addiu("sp", "sp", -64)
    asm.sd("s0", 0, "sp")
    asm.sd("s1", 8, "sp")
    asm.sd("s2", 16, "sp")
    asm.sd("s3", 24, "sp")
    asm.sd("s4", 32, "sp")
    asm.sd("ra", 40, "sp")
    asm.daddu("s3", "a0", "zero")  # s3 = voice
    asm.daddu("s0", "a1", "zero")  # s0 = sounddef_ptr
    asm.jal(TARGET_SOUND_ATTACH)
    asm.nop()
    asm.daddu("s1", "v0", "zero")  # preserve return value

    # Guard 1: verify non-null sounddef & voice and Sound_Attach success (voice+24 != 0).
    asm.beq("s0", "zero", "play_epilogue")
    asm.nop()
    asm.beq("s3", "zero", "play_epilogue")
    asm.nop()
    asm.lbu("t0", 24, "s3")
    asm.beq("t0", "zero", "play_epilogue")
    asm.nop()

    asm.load_u32("t8", TABLE_RING_CURSOR)
    asm.lw("t0", 4, "t8")
    asm.load_u32("t1", TABLE_RING_MAGIC)
    asm.bne("t0", "t1", "play_dynamic")
    asm.nop()

    asm.load_u32("t2", TABLE_RING_BASE)
    asm.label("play_lookup_loop")
    asm.lw("t0", 0, "t2")
    asm.bne("t0", "s0", "play_lookup_next")
    asm.nop()
    asm.lw("t3", 4, "t2")
    asm.andi("t0", "t3", 1)
    asm.bne("t0", "zero", "play_epilogue")  # Guard 2: one_shot already fired in this WAD load
    asm.nop()
    asm.daddu("s4", "t2", "zero")  # preserve ring slot ptr
    asm.b("play_found")
    asm.nop()
    asm.label("play_lookup_next")
    asm.addiu("t2", "t2", 8)
    asm.bne("t2", "t8", "play_lookup_loop")
    asm.nop()

    # Dynamic type==2 fallback (HUD_PlaySound direct-hashed voices e.g. SND_MI_RAGEMIME)
    asm.label("play_dynamic")
    asm.daddu("s4", "zero", "zero")
    asm.lhu("t0", 2, "s0")
    asm.andi("t0", "t0", 0x0FFF)
    asm.addiu("t1", "zero", 2)
    asm.bne("t0", "t1", "play_epilogue")
    asm.nop()
    asm.lw("t4", 8, "s0")
    asm.beq("t4", "zero", "play_epilogue")
    asm.nop()
    asm.load_u32("t3", table_addr)
    asm.label("play_dyn_loop")
    asm.lw("t0", 0, "t3")
    asm.beq("t0", "zero", "play_epilogue")
    asm.nop()
    asm.beq("t0", "t4", "play_found")
    asm.nop()
    asm.addiu("t3", "t3", 12)
    asm.b("play_dyn_loop")
    asm.nop()

    asm.label("play_found")
    asm.beq("t3", "zero", "play_epilogue")
    asm.nop()
    asm.daddu("s2", "t3", "zero")  # preserve table row ptr across FindMsg
    asm.lw("a0", 4, "s2")  # msg_id | one_shot_bit
    asm.andi("a0", "a0", 0xFFFF)
    asm.beq("a0", "zero", "play_epilogue")
    asm.nop()
    # Guard 6: ensure msg_id exists in EE RAM msgs_en.txt (stale pre-4B Save State safety).
    asm.daddu("a1", "zero", "zero")
    asm.jal(TARGET_FIND_MSG)
    asm.nop()
    asm.beq("v0", "zero", "play_epilogue")
    asm.nop()
    asm.lw("a1", 4, "s2")
    asm.andi("a1", "a1", 0xFFFF)
    asm.lw("t2", 8, "s2")  # page_dur_f32_bits

    _emit_hud_dispatch(
        asm,
        "t2",
        "play_epilogue",
        prefix="play",
        protect_native_and_dedup=True,
        handle_one_shot=True,
    )

    asm.label("play_epilogue")
    asm.daddu("v0", "s1", "zero")
    asm.ld("s0", 0, "sp")
    asm.ld("s1", 8, "sp")
    asm.ld("s2", 16, "sp")
    asm.ld("s3", 24, "sp")
    asm.ld("s4", 32, "sp")
    asm.ld("ra", 40, "sp")
    asm.jr("ra")
    asm.addiu("sp", "sp", 64)

    if asm.pc > table_addr:
        raise AssertionError(f"Hook code end 0x{asm.pc:08X} overlaps table_addr 0x{table_addr:08X}")
    cave_patches = asm.finalize()

    table_patches: list[tuple[int, int]] = []
    cur = table_addr
    for h, msg_word, dur_bits in rows:
        table_patches.append((cur, h))
        table_patches.append((cur + 4, msg_word))
        table_patches.append((cur + 8, dur_bits))
        cur += 12
    # Null sentinel row
    table_patches.extend([(cur, 0), (cur + 4, 0), (cur + 8, 0)])
    cur += 12
    if cur > TABLE_RING_BASE:
        raise AssertionError(f"Static table end 0x{cur:08X} overflows into ring buffer 0x{TABLE_RING_BASE:08X}")

    patches = [
        (HOOK_REG_SITE, encode_j_type(0x03, hook_reg_va)),
        (HOOK_PLAY_SITE, encode_j_type(0x03, hook_play_va)),
        *cave_patches,
        *table_patches,
    ]
    validate_patch_addresses(patches)
    return patches


def validate_patch_addresses(patches: list[tuple[int, int]]) -> None:
    """Ensure no patch writes unaligned, duplicate, or mutable EE addresses."""
    seen: set[int] = set()
    for addr, _word in patches:
        if addr & 3:
            raise AssertionError(f"Unaligned patch address: 0x{addr:08X}")
        if addr in seen:
            raise AssertionError(f"Duplicate patch address: 0x{addr:08X}")
        seen.add(addr)
        if addr in (HOOK_REG_SITE, HOOK_PLAY_SITE):
            continue
        if not (CODE_CAVE_BASE <= addr < RING_BUFFER_BASE):
            raise AssertionError(f"Patch address outside static code cave [0x000F0000, 0x000F8000): 0x{addr:08X}")


def format_pnach(
    patches: list[tuple[int, int]],
    *,
    title: str = "God of War (USA) (SCUS-97399)",
    section: str = "GoW TR Oyun Ici Altyazi (Test)",
    description: str = "Oyun ici sesli konusmalarda (.VAG) test amacli Turkce altyazi kancasi",
) -> str:
    lines = [
        f"gametitle={title}",
        f"comment={section}",
        "",
        f"[{section}]",
        "author=GoW-A55-TR",
        f"description={description}",
    ]
    for addr, word in patches:
        lines.append(f"patch=1,EE,{addr:08X},word,{word:08X}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate SCUS-97399 .pnach hook for GoW1 in-game VAG subtitles")
    parser.add_argument("--mode", default="poc", choices=("poc", "table"), help="Patch generation mode")
    parser.add_argument("--subs", help="Path to vag_subs_tr.json (required for --mode table)")
    parser.add_argument("--elf", default=str(Path(__file__).resolve().parent.parent / "work" / "SCUS_973.99"), help="Optional SCUS_973.99 path to verify")
    parser.add_argument("--out", required=True, help="Output .pnach file path")
    args = parser.parse_args(argv)

    elf_path = Path(args.elf)
    if elf_path.is_file():
        verify_elf_targets(elf_path)

    if args.mode == "table":
        if not args.subs:
            parser.error("--subs is required when --mode table is used")
        subs_data = json.loads(Path(args.subs).read_text(encoding="utf-8"))
        entries = subs_data.get("entries", [])
        patches = build_table_patches(entries)
        pnach_text = format_pnach(
            patches,
            section="GoW TR Oyun Ici Altyazi",
            description=f"Oyun ici gercek zamanli konusmalar (.VAG/SBK) icin {len(entries)} Turkce altyazi",
        )
    else:
        patches = build_poc_patches()
        pnach_text = format_pnach(patches)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(pnach_text, encoding="utf-8")
    print(f"Wrote {out_path} ({len(patches)} words, mode={args.mode})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
