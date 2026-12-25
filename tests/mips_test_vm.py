"""Minimal MIPS R5900 (EE) virtual machine for executing and verifying .pnach code caves."""

from __future__ import annotations

import math
import re
import struct
from typing import Callable

MASK32 = 0xFFFFFFFF
MASK64 = 0xFFFFFFFFFFFFFFFF
PAGE_SHIFT = 12
PAGE_SIZE = 1 << PAGE_SHIFT
RETURN_SENTINEL = 0x0000FFFC

REGS = [
    "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3",
    "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7",
    "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7",
    "t8", "t9", "k0", "k1", "gp", "sp", "fp", "ra",
]
CALLER_SAVED_GPRS = (1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 24, 25)
CALLEE_SAVED_GPRS = (16, 17, 18, 19, 20, 21, 22, 23, 28, 29, 30)
PNACH_WORD_RE = re.compile(r"^patch=\d+,EE,([0-9A-Fa-f]{8}),word,([0-9A-Fa-f]{8})$")


def sext32(val: int) -> int:
    val &= MASK32
    return (val | 0xFFFFFFFF00000000) if (val & 0x80000000) else val


def sext16(val: int) -> int:
    val &= 0xFFFF
    return val - 0x10000 if val >= 0x8000 else val


def sext8(val: int) -> int:
    val &= 0xFF
    return val - 0x100 if val >= 0x80 else val


def s64(val: int) -> int:
    val &= MASK64
    return val - 0x10000000000000000 if val >= 0x8000000000000000 else val


def f32_from_bits(bits: int) -> float:
    return struct.unpack("<f", struct.pack("<I", bits & MASK32))[0]


def bits_from_f32(val: float) -> int:
    return struct.unpack("<I", struct.pack("<f", float(val)))[0]


class MipsTestVM:
    """Instruction-accurate MIPS R5900 test VM with EE memory traps and caller-save poisoning."""

    def __init__(self, *, low_guard_end: int = 0x00010000) -> None:
        self.pages: dict[int, bytearray] = {}
        self.low_guard_end = low_guard_end
        self.write_protected_ranges: list[tuple[int, int]] = []
        self.stubs: dict[int, Callable[[MipsTestVM], int | None]] = {}
        self.gpr: list[int] = [0] * 32
        self.fpr: list[int] = [0] * 32
        self.fpu_cc: bool = False
        self.fpu_cc_age: int = 10
        self.pc: int = 0
        self.alloc_cursor: int = 0x00800000

    def protect_range(self, start: int, end: int) -> None:
        self.write_protected_ranges.append((start, end))

    def _check_span(self, addr: int, length: int, *, write: bool) -> int:
        addr &= MASK32
        if length <= 0:
            return addr
        end = addr + length
        if addr < self.low_guard_end:
            raise AssertionError(f"NULL/low-page {'write' if write else 'read'} at 0x{addr:08X}")
        if write:
            for lo, hi in self.write_protected_ranges:
                if addr < hi and end > lo:
                    raise AssertionError(
                        f"Forbidden write into write-protected range [0x{lo:08X}, 0x{hi:08X}) at 0x{addr:08X}"
                    )
        return addr

    def _check_addr(self, addr: int, size: int, *, write: bool) -> int:
        addr &= MASK32
        if size > 1 and (addr & (size - 1)) != 0:
            raise AssertionError(f"Unaligned {size}-byte {'write' if write else 'read'} at 0x{addr:08X}")
        return self._check_span(addr, size, write=write)

    def _page(self, page_idx: int) -> bytearray:
        pg = self.pages.get(page_idx)
        if pg is None:
            pg = bytearray(PAGE_SIZE)
            self.pages[page_idx] = pg
        return pg

    def write_bytes(self, addr: int, data: bytes, *, enforce_protection: bool = True) -> None:
        if enforce_protection:
            self._check_span(addr, len(data), write=True)
        for off, b in enumerate(data):
            cur = (addr + off) & MASK32
            pg = self._page(cur >> PAGE_SHIFT)
            pg[cur & (PAGE_SIZE - 1)] = b

    def read_bytes(self, addr: int, length: int) -> bytes:
        self._check_span(addr, length, write=False)
        out = bytearray(length)
        for off in range(length):
            cur = (addr + off) & MASK32
            pg = self.pages.get(cur >> PAGE_SHIFT)
            out[off] = pg[cur & (PAGE_SIZE - 1)] if pg is not None else 0
        return bytes(out)

    def read_u8(self, addr: int) -> int:
        addr = self._check_addr(addr, 1, write=False)
        pg = self.pages.get(addr >> PAGE_SHIFT)
        return pg[addr & (PAGE_SIZE - 1)] if pg is not None else 0

    def write_u8(self, addr: int, val: int) -> None:
        addr = self._check_addr(addr, 1, write=True)
        self._page(addr >> PAGE_SHIFT)[addr & (PAGE_SIZE - 1)] = val & 0xFF

    def read_u16(self, addr: int) -> int:
        self._check_addr(addr, 2, write=False)
        return struct.unpack("<H", self.read_bytes(addr, 2))[0]

    def write_u16(self, addr: int, val: int) -> None:
        self._check_addr(addr, 2, write=True)
        self.write_bytes(addr, struct.pack("<H", val & 0xFFFF))

    def read_u32(self, addr: int) -> int:
        self._check_addr(addr, 4, write=False)
        return struct.unpack("<I", self.read_bytes(addr, 4))[0]

    def write_u32(self, addr: int, val: int, *, enforce_protection: bool = True) -> None:
        if enforce_protection:
            self._check_addr(addr, 4, write=True)
        else:
            if addr & 3:
                raise AssertionError(f"Unaligned u32 write at 0x{addr:08X}")
        self.write_bytes(addr, struct.pack("<I", val & MASK32), enforce_protection=enforce_protection)

    def read_u64(self, addr: int) -> int:
        self._check_addr(addr, 8, write=False)
        return struct.unpack("<Q", self.read_bytes(addr, 8))[0]

    def write_u64(self, addr: int, val: int) -> None:
        self._check_addr(addr, 8, write=True)
        self.write_bytes(addr, struct.pack("<Q", val & MASK64))

    def read_cstr(self, addr: int, max_len: int = 256) -> str:
        buf = bytearray()
        for off in range(max_len):
            b = self.read_u8(addr + off)
            if b == 0:
                break
            buf.append(b)
        return buf.decode("ascii", errors="replace")

    def alloc_bytes(self, data: bytes, align: int = 16) -> int:
        self.alloc_cursor = (self.alloc_cursor + align - 1) & ~(align - 1)
        addr = self.alloc_cursor
        self.write_bytes(addr, data)
        self.alloc_cursor += len(data)
        return addr

    def alloc_cstr(self, text: str) -> int:
        return self.alloc_bytes(text.encode("ascii") + b"\x00", align=4)

    def load_pnach(self, pnach_text: str) -> dict[int, int]:
        loaded: dict[int, int] = {}
        for line in pnach_text.splitlines():
            m = PNACH_WORD_RE.match(line.strip())
            if not m:
                continue
            addr = int(m.group(1), 16)
            word = int(m.group(2), 16)
            self.write_u32(addr, word, enforce_protection=False)
            loaded[addr] = word
        return loaded

    def decode_jal(self, site_addr: int) -> int:
        word = self.read_u32(site_addr)
        if (word >> 26) != 0x03:
            raise AssertionError(f"Expected JAL opcode at 0x{site_addr:08X}, got 0x{word:08X}")
        return ((site_addr + 4) & 0xF0000000) | ((word & 0x03FFFFFF) << 2)

    def _poison_caller_saved(self) -> None:
        for r in CALLER_SAVED_GPRS:
            self.gpr[r] = 0xDEAD0000BEEF0000 | r
        for f in range(20):
            self.fpr[f] = 0x7FC0DEAD

    def call(
        self,
        entry_va: int,
        *,
        a0: int = 0,
        a1: int = 0,
        a2: int = 0,
        a3: int = 0,
        max_steps: int = 50_000,
    ) -> int:
        canaries = {r: 0xCAFE0000DEAD0000 | (r << 8) | r for r in CALLEE_SAVED_GPRS}
        for r, val in canaries.items():
            self.gpr[r] = val
        self.gpr[0] = 0
        self.gpr[29] = 0x01FFE000  # 16-byte aligned stack
        self.gpr[31] = RETURN_SENTINEL
        self.gpr[4] = sext32(a0)
        self.gpr[5] = sext32(a1)
        self.gpr[6] = sext32(a2)
        self.gpr[7] = sext32(a3)
        self.gpr[2] = 0xBAD00000BAD00002
        self._poison_caller_saved()
        self.gpr[4] = sext32(a0)
        self.gpr[5] = sext32(a1)
        self.gpr[6] = sext32(a2)
        self.gpr[7] = sext32(a3)

        self.pc = entry_va & MASK32
        pending_target: int | None = None

        for _ in range(max_steps):
            self.gpr[0] = 0
            if self.pc == RETURN_SENTINEL:
                for r, val in canaries.items():
                    if r == 29:
                        assert self.gpr[r] == 0x01FFE000, f"sp corrupted: 0x{self.gpr[r]:016X}"
                    else:
                        assert self.gpr[r] == val, (
                            f"Callee-saved {REGS[r]} corrupted: expected 0x{val:016X}, got 0x{self.gpr[r]:016X}"
                        )
                return self.gpr[2]

            if self.pc in self.stubs:
                if pending_target is not None:
                    raise AssertionError(f"Entered native stub inside delay slot at 0x{self.pc:08X}")
                if (self.gpr[29] & 0xF) != 0:
                    raise AssertionError(f"Unaligned sp 0x{self.gpr[29]:016X} at native jal 0x{self.pc:08X}")
                ret = self.stubs[self.pc](self)
                self._poison_caller_saved()
                if ret is not None:
                    self.gpr[2] = sext32(ret)
                self.pc = self.gpr[31] & MASK32
                continue

            cur_pc = self.pc
            w = self.read_u32(cur_pc)
            op = (w >> 26) & 0x3F
            rs = (w >> 21) & 0x1F
            rt = (w >> 16) & 0x1F
            rd = (w >> 11) & 0x1F
            sa = (w >> 6) & 0x1F
            fn = w & 0x3F
            imm = w & 0xFFFF
            simm = sext16(imm)

            armed_now: int | None = None
            set_cc_now = False

            if op == 0:
                if fn == 0x00:  # sll / nop
                    self.gpr[rd] = sext32(((self.gpr[rt] & MASK32) << sa) & MASK32)
                elif fn == 0x02:  # srl
                    self.gpr[rd] = sext32((self.gpr[rt] & MASK32) >> sa)
                elif fn == 0x08:  # jr
                    if pending_target is not None:
                        raise AssertionError(f"Branch/jump inside delay slot at 0x{cur_pc:08X}")
                    armed_now = self.gpr[rs] & MASK32
                elif fn == 0x21:  # addu
                    self.gpr[rd] = sext32(self.gpr[rs] + self.gpr[rt])
                elif fn == 0x23:  # subu
                    self.gpr[rd] = sext32(self.gpr[rs] - self.gpr[rt])
                elif fn == 0x2A:  # slt
                    self.gpr[rd] = 1 if s64(self.gpr[rs]) < s64(self.gpr[rt]) else 0
                elif fn == 0x2B:  # sltu
                    self.gpr[rd] = 1 if self.gpr[rs] < self.gpr[rt] else 0
                elif fn == 0x2D:  # daddu
                    self.gpr[rd] = (self.gpr[rs] + self.gpr[rt]) & MASK64
                else:
                    raise NotImplementedError(f"Unhandled SPECIAL fn=0x{fn:02X} at 0x{cur_pc:08X}: 0x{w:08X}")
            elif op == 0x03:  # jal
                if pending_target is not None:
                    raise AssertionError(f"Branch/jump inside delay slot at 0x{cur_pc:08X}")
                self.gpr[31] = sext32(cur_pc + 8)
                armed_now = ((cur_pc + 4) & 0xF0000000) | ((w & 0x03FFFFFF) << 2)
            elif op == 0x04:  # beq / b
                if pending_target is not None:
                    raise AssertionError(f"Branch/jump inside delay slot at 0x{cur_pc:08X}")
                if self.gpr[rs] == self.gpr[rt]:
                    armed_now = (cur_pc + 4 + (simm << 2)) & MASK32
            elif op == 0x05:  # bne
                if pending_target is not None:
                    raise AssertionError(f"Branch/jump inside delay slot at 0x{cur_pc:08X}")
                if self.gpr[rs] != self.gpr[rt]:
                    armed_now = (cur_pc + 4 + (simm << 2)) & MASK32
            elif op == 0x09:  # addiu
                self.gpr[rt] = sext32(self.gpr[rs] + simm)
            elif op == 0x0A:  # slti
                self.gpr[rt] = 1 if s64(self.gpr[rs]) < simm else 0
            elif op == 0x0B:  # sltiu
                self.gpr[rt] = 1 if self.gpr[rs] < (simm & MASK64) else 0
            elif op == 0x0C:  # andi
                self.gpr[rt] = self.gpr[rs] & imm
            elif op == 0x0D:  # ori
                self.gpr[rt] = self.gpr[rs] | imm
            elif op == 0x0F:  # lui
                self.gpr[rt] = sext32(imm << 16)
            elif op == 0x11:  # COP1
                if rs == 0x04:  # mtc1
                    self.fpr[rd] = self.gpr[rt] & MASK32
                elif rs == 0x08:  # bc1f / bc1t
                    if pending_target is not None:
                        raise AssertionError(f"Branch/jump inside delay slot at 0x{cur_pc:08X}")
                    if self.fpu_cc_age < 1:
                        raise AssertionError(f"R5900 c.lt.s -> bc1* hazard without delay insn at 0x{cur_pc:08X}")
                    cond = self.fpu_cc if (rt & 1) else (not self.fpu_cc)
                    if cond:
                        armed_now = (cur_pc + 4 + (simm << 2)) & MASK32
                elif rs == 0x10 and fn == 0x34:  # c.lt.s
                    fs_val = f32_from_bits(self.fpr[rd])
                    ft_val = f32_from_bits(self.fpr[rt])
                    self.fpu_cc = False if (math.isnan(fs_val) or math.isnan(ft_val)) else (fs_val < ft_val)
                    self.fpu_cc_age = 0
                    set_cc_now = True
                else:
                    raise NotImplementedError(f"Unhandled COP1 insn at 0x{cur_pc:08X}: 0x{w:08X}")
            elif op == 0x20:  # lb
                self.gpr[rt] = sext8(self.read_u8(self.gpr[rs] + simm)) & MASK64
            elif op == 0x21:  # lh
                self.gpr[rt] = sext16(self.read_u16(self.gpr[rs] + simm)) & MASK64
            elif op == 0x23:  # lw
                self.gpr[rt] = sext32(self.read_u32(self.gpr[rs] + simm))
            elif op == 0x24:  # lbu
                self.gpr[rt] = self.read_u8(self.gpr[rs] + simm)
            elif op == 0x25:  # lhu
                self.gpr[rt] = self.read_u16(self.gpr[rs] + simm)
            elif op == 0x28:  # sb
                self.write_u8(self.gpr[rs] + simm, self.gpr[rt])
            elif op == 0x29:  # sh
                self.write_u16(self.gpr[rs] + simm, self.gpr[rt])
            elif op == 0x2B:  # sw
                self.write_u32(self.gpr[rs] + simm, self.gpr[rt])
            elif op == 0x31:  # lwc1
                self.fpr[rt] = self.read_u32(self.gpr[rs] + simm)
            elif op == 0x37:  # ld
                self.gpr[rt] = self.read_u64(self.gpr[rs] + simm)
            elif op == 0x3F:  # sd
                self.write_u64(self.gpr[rs] + simm, self.gpr[rt])
            else:
                raise NotImplementedError(f"Unhandled opcode 0x{op:02X} at 0x{cur_pc:08X}: 0x{w:08X}")

            self.gpr[0] = 0
            if not set_cc_now:
                self.fpu_cc_age += 1

            if pending_target is not None:
                self.pc = pending_target
                pending_target = None
            else:
                self.pc = (cur_pc + 4) & MASK32
                if armed_now is not None:
                    pending_target = armed_now

        raise AssertionError(f"Runaway execution exceeded {max_steps} steps from 0x{entry_va:08X}")
