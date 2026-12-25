#!/usr/bin/env python3
"""Validate Turkish FLP StaticLabel JSON translations against real WAD FLP fonts and gap offsets."""

from __future__ import annotations

import json
import re
import struct
import sys
from pathlib import Path

TR_MAP: dict[str, int] = {
    "Â": 0xC2,
    "Ç": 0xC7,
    "Ğ": 0xD0,
    "Ö": 0xD6,
    "Ü": 0xDC,
    "İ": 0xDD,
    "Ş": 0xDE,
    "â": 0xE2,
    "ç": 0xE7,
    "ğ": 0xF0,
    "ö": 0xF6,
    "ü": 0xFC,
    "ı": 0xFD,
    "ş": 0xFE,
}

INTERNAL_GAP_RE = re.compile(r"(?<=\S) {3,}(?=\S)")
TRAILING_GAP_RE = re.compile(r"(?<=\S) {3,}$")


def _pad4(n: int) -> int:
    return (n + 3) & ~3


def load_trf0_widths(fnt_path: Path, aliases_path: Path) -> dict[int, int]:
    fnt = fnt_path.read_bytes()
    if fnt[:4] != b"BMF\x03":
        raise ValueError(f"Invalid BMF header in {fnt_path}")
    aliases: dict[str, int] = json.loads(aliases_path.read_text(encoding="utf-8"))
    tr_widths: dict[int, int] = {}
    pos = 4
    while pos < len(fnt):
        block_id = fnt[pos]
        block_len = struct.unpack_from("<I", fnt, pos + 1)[0]
        if block_id == 4:
            p = pos + 5
            end = pos + 5 + block_len
            while p < end:
                cid, _x, _y, _w, _h, _xo, _yo, xadv, _pg, _chnl = struct.unpack_from("<IHHHHhhhBB", fnt, p)
                ch = chr(cid)
                if ch not in aliases:
                    raise ValueError(f"Glyph {ch!r} in {fnt_path} missing from {aliases_path}")
                tr_widths[aliases[ch]] = xadv * 16
                p += 20
        pos += 5 + block_len
    return tr_widths


def load_flp_font_and_labels(
    wad_path: Path, flp_name: str, tr_widths: dict[int, int]
) -> tuple[dict[int, int], list[list[dict[str, object]]]]:
    data = wad_path.read_bytes()
    idx = data.find(flp_name.encode("ascii") + b"\x00")
    if idx < 8:
        raise KeyError(f"{flp_name} tag not found in {wad_path}")
    _, _, size = struct.unpack_from("<HHI", data, idx - 8)
    buf = data[idx - 8 + 32 : idx - 8 + 32 + size]

    n_ghi = struct.unpack_from("<I", buf, 0x0C)[0]
    n_mpr = struct.unpack_from("<I", buf, 0x14)[0]
    n_fnt = struct.unpack_from("<I", buf, 0x1C)[0]
    n_stl = struct.unpack_from("<I", buf, 0x24)[0]
    if n_fnt != 1:
        raise ValueError(f"Expected 1 font in {flp_name}, got {n_fnt}")

    pos = 0x60 + n_ghi * 4
    mprs = []
    for _ in range(n_mpr):
        _, nmat = struct.unpack_from("<hH", buf, pos)
        mprs.append(nmat)
        pos += 8
    for nmat in mprs:
        pos += nmat * 8

    cc, _u4, _sz, _u8, _ua, flg = struct.unpack_from("<IHHHHH", buf, pos)
    pos += 0x24
    if flg & (2 | 4):
        mats = []
        for _ in range(cc):
            _, nm = struct.unpack_from("<hH", buf, pos)
            mats.append(nm)
            pos += 8
        for nm in mats:
            pos += nm * 8

    raw_widths = struct.unpack_from("<" + "h" * cc, buf, pos)
    pos = _pad4(pos + cc * 2)
    map_len = 0x100 if (flg & 1) else cc
    cmap = struct.unpack_from("<" + "h" * map_len, buf, pos)
    pos = _pad4(pos + map_len * 2)

    width_table: dict[int, int] = {}
    inv_gid: dict[int, str] = {}
    for code, gid in enumerate(cmap):
        if gid >= 0:
            width_table[code] = raw_widths[gid]
            inv_gid[gid] = chr(code) if 32 <= code < 127 else f"[{code:02x}]"
    for code, w16 in tr_widths.items():
        if code in width_table:
            raise ValueError(f"Turkish cp1254 code 0x{code:02X} already mapped in {flp_name}")
        width_table[code] = w16

    stl_lens = []
    for _ in range(n_stl):
        stl_lens.append(struct.unpack_from("<I", buf, pos + 0x14)[0])
        pos += 0x24

    labels: list[list[dict[str, object]]] = []
    for rlen in stl_lens:
        rbuf = buf[pos : pos + rlen]
        pos = _pad4(pos + rlen)
        i = 0
        cmds: list[dict[str, object]] = []
        active_scale = 1.0
        while i < len(rbuf):
            op = rbuf[i]
            i += 1
            if op & 0x80:
                ox = None
                oy = None
                if op & 8:
                    _fh, fs = struct.unpack_from("<Hh", rbuf, i)
                    active_scale = fs / 1024.0
                    i += 4
                if op & 4:
                    i += 4
                if op & 2:
                    ox = struct.unpack_from("<h", rbuf, i)[0] / 16.0
                    i += 2
                if op & 1:
                    oy = struct.unpack_from("<h", rbuf, i)[0] / 16.0
                    i += 2
                cmds.append({"flags": op & 0x7F, "ox": ox, "oy": oy, "scale": active_scale, "glyphs": []})
            else:
                for _ in range(op):
                    gid, w = struct.unpack_from("<Hh", rbuf, i)
                    i += 4
                    cmds[-1]["glyphs"].append((inv_gid[gid], w / 16.0))
        labels.append(cmds)

    return width_table, labels


def encode_cp1254_bytes(s: str, width_table: dict[int, int]) -> bytes:
    out = bytearray()
    for ch in s:
        if 0x20 <= ord(ch) <= 0x7E:
            code = ord(ch)
        elif ch in TR_MAP:
            code = TR_MAP[ch]
        else:
            raise ValueError(f"Unsupported character {ch!r} (U+{ord(ch):04X}) in {s!r}")
        if code not in width_table:
            raise ValueError(f"Character {ch!r} (0x{code:02X}) not mapped in target FLP font in {s!r}")
        out.append(code)
    return bytes(out)


def gap_spans_px(text: str, widths_px: list[float], include_trailing: bool) -> list[tuple[int, float]]:
    spans: list[tuple[int, float]] = []
    for m in INTERNAL_GAP_RE.finditer(text):
        spans.append((m.end() - m.start(), sum(widths_px[: m.start()])))
    if include_trailing:
        m = TRAILING_GAP_RE.search(text)
        if m:
            spans.append((m.end() - m.start(), sum(widths_px[: m.start()])))
    return spans


def validate_labels(
    wad_path: Path,
    flp_name: str,
    labels_json_path: Path,
    fnt_path: Path,
    aliases_path: Path,
    trailing_slot_indices: tuple[int, ...] = (),
    swim_tight_indices: tuple[int, ...] = (),
) -> None:
    tr_widths = load_trf0_widths(fnt_path, aliases_path)
    width_table, orig_labels = load_flp_font_and_labels(wad_path, flp_name, tr_widths)
    tr_map: dict[str, list[str]] = json.loads(labels_json_path.read_text(encoding="utf-8"))

    if not tr_map:
        raise ValueError(f"No labels in {labels_json_path}")

    gap_checks = 0
    max_gap_delta = 0.0
    max_cmd_len = 0

    for k in sorted(tr_map, key=lambda x: int(x)):
        idx = int(k)
        new_lines = tr_map[k]
        if idx < 0 or idx >= len(orig_labels):
            raise ValueError(f"{flp_name} label index {idx} out of range")
        orig_cmds = orig_labels[idx]
        if len(new_lines) != len(orig_cmds):
            raise ValueError(
                f"{flp_name}[{idx}] cmd count mismatch: translated {len(new_lines)} != original {len(orig_cmds)}"
            )

        include_trailing = idx in trailing_slot_indices
        for ci, (cmd, new_line) in enumerate(zip(orig_cmds, new_lines)):
            cp_bytes = encode_cp1254_bytes(new_line, width_table)
            if len(cp_bytes) > 120:
                raise ValueError(f"{flp_name}[{idx}].cmd[{ci}] exceeds 120 glyphs ({len(cp_bytes)}): {new_line!r}")
            max_cmd_len = max(max_cmd_len, len(cp_bytes))

            orig_text = "".join(g[0] for g in cmd["glyphs"])
            orig_widths = [float(g[1]) for g in cmd["glyphs"]]
            orig_tot_w = sum(orig_widths)

            scale = float(cmd["scale"])
            new_widths = [width_table[b] / 16.0 * scale for b in cp_bytes]
            new_tot_w = sum(new_widths)

            orig_gaps = gap_spans_px(orig_text, orig_widths, include_trailing)
            new_gaps = gap_spans_px(new_line, new_widths, include_trailing)
            if orig_gaps:
                gap_checks += 1
                if len(new_gaps) != len(orig_gaps):
                    raise ValueError(
                        f"{flp_name}[{idx}].cmd[{ci}] gap count mismatch: "
                        f"orig={len(orig_gaps)} ({orig_text!r}) vs new={len(new_gaps)} ({new_line!r})"
                    )
                for gi, ((_on, ox0), (_nn, nx0)) in enumerate(zip(orig_gaps, new_gaps)):
                    delta = nx0 - ox0
                    max_gap_delta = max(max_gap_delta, abs(delta))
                    if abs(delta) > 10.0:
                        raise ValueError(
                            f"{flp_name}[{idx}].cmd[{ci}] gap #{gi} X shifted by {delta:+.1f} px (>10 px): "
                            f"orig_x={ox0:.1f} ({orig_text!r}) vs new_x={nx0:.1f} ({new_line!r})"
                        )

            if idx in swim_tight_indices and new_tot_w > orig_tot_w + 8.0:
                raise ValueError(
                    f"{flp_name}[{idx}].cmd[{ci}] too wide ({new_tot_w:.1f} px > {orig_tot_w + 8.0:.1f} px): {new_line!r}"
                )

    print(
        f"Validated {flp_name}: {len(tr_map)}/{len(orig_labels)} labels ok, "
        f"gap_checks={gap_checks} (max_gap_delta={max_gap_delta:.1f} px), max_cmd_len={max_cmd_len}"
    )


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    base = repo_root / "work"
    tr_base = repo_root / "translations"
    fnt_p = tr_base / "trfont/trf0.fnt"
    aliases_p = tr_base / "trfont/font_aliases_tr.cfg"
    shell_json = tr_base / "labels_shell_tr.json"
    hud_json = tr_base / "labels_hud_tr.json"

    if len(sys.argv) == 1 or "shell" in sys.argv[1:]:
        validate_labels(
            base / "wad_extracted/R_SHELL.WAD",
            "FLP_Shell",
            shell_json,
            fnt_p,
            aliases_p,
            trailing_slot_indices=(62, 81),
        )
    if len(sys.argv) == 1 or "hud" in sys.argv[1:]:
        validate_labels(
            base / "wad_extracted/R_PERM.WAD",
            "FLP_HUD",
            hud_json,
            fnt_p,
            aliases_p,
            swim_tight_indices=(119, 121),
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
