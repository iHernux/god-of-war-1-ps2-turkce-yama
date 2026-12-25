#!/usr/bin/env python3
"""Generate a 14-glyph Turkish Windows-1254 BMFont (.fnt + .png + .zip) calibrated to GoW1 FLP_HUD."""

from __future__ import annotations

import json
import struct
import subprocess
import sys
import zipfile
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

# 14 Turkish characters in Windows-1254: (Unicode char, Windows-1254 byte)
TURKISH_CHARS: list[tuple[str, int]] = [
    ("Ç", 0xC7),
    ("ç", 0xE7),
    ("Ğ", 0xD0),
    ("ğ", 0xF0),
    ("İ", 0xDD),
    ("ı", 0xFD),
    ("Ö", 0xD6),
    ("ö", 0xF6),
    ("Ş", 0xDE),
    ("ş", 0xFE),
    ("Ü", 0xDC),
    ("ü", 0xFC),
    ("Â", 0xC2),
    ("â", 0xE2),
]

TARGET_CAP_HEIGHT = 40
HUD_ADVANCE_A = 48.5
COMMON_BASE = 60
ATLAS_W = 256
ATLAS_H = 128
PAD = 2


def find_serif_bold_font() -> Path:
    for query in ("Liberation Serif:style=Bold", "DejaVu Serif:style=Bold"):
        out = subprocess.check_output(["fc-match", "-f", "%{file}", query], text=True).strip()
        p = Path(out)
        if p.is_file():
            return p
    raise FileNotFoundError("Could not find Liberation Serif Bold or DejaVu Serif Bold")


def calibrate_font(font_path: Path) -> ImageFont.FreeTypeFont:
    best_size = 56
    best_diff = 10**9
    for sz in range(36, 84):
        f = ImageFont.truetype(str(font_path), sz)
        _, top, _, bot = f.getbbox("A", anchor="ls")
        h = bot - top
        diff = abs(h - TARGET_CAP_HEIGHT)
        if diff < best_diff or (diff == best_diff and h == TARGET_CAP_HEIGHT):
            best_diff = diff
            best_size = sz
    return ImageFont.truetype(str(font_path), best_size)


def render_glyph_mask(font: ImageFont.FreeTypeFont, ch: str) -> tuple[Image.Image, int, int, float]:
    bx0, by0, bx1, by1 = font.getbbox(ch, anchor="ls")
    w = max(1, bx1 - bx0 + 2)
    h = max(1, by1 - by0 + 2)
    mask = Image.new("L", (w, h), 0)
    draw = ImageDraw.Draw(mask)
    draw_x = -bx0 + 1
    draw_y = -by0 + 1
    draw.text((draw_x, draw_y), ch, fill=255, font=font, anchor="ls")
    # Crop tight around non-zero alpha pixels so atlas stays compact and exact.
    nz = mask.getbbox()
    if nz is None:
        return Image.new("L", (1, 1), 0), 0, -TARGET_CAP_HEIGHT, font.getlength(ch)
    cx0, cy0, cx1, cy1 = nz
    cropped = mask.crop((cx0, cy0, cx1, cy1))
    xoffset = (bx0 - 1) + cx0
    yoffset_rel_baseline = (by0 - 1) + cy0
    return cropped, xoffset, yoffset_rel_baseline, font.getlength(ch)


def build_bmfont_binary(
    font_name: str,
    line_height: int,
    base: int,
    scale_w: int,
    scale_h: int,
    page_name: str,
    chars: list[dict[str, int]],
) -> bytes:
    buf = bytearray(b"BMF\x03")

    def add_block(block_id: int, payload: bytes) -> None:
        buf.append(block_id)
        buf.extend(struct.pack("<I", len(payload)))
        buf.extend(payload)

    # Block 1: INFO
    info_payload = struct.pack(
        "<hBBHBBBBBBBB",
        TARGET_CAP_HEIGHT,  # fontSize
        0x40,               # bitField (unicode=1)
        0,                  # charSet
        100,                # stretchH
        1,                  # aa
        PAD, PAD, PAD, PAD, # padding up, right, down, left
        PAD, PAD,           # spacing horiz, vert
        0,                  # outline
    ) + font_name.encode("ascii") + b"\x00"
    add_block(1, info_payload)

    # Block 2: COMMON
    common_payload = struct.pack(
        "<HHHHHBBBBB",
        line_height,
        base,
        scale_w,
        scale_h,
        1,          # pages
        0,          # bitField
        0, 4, 4, 4, # alphaChnl=0 (glyph), rgb=4
    )
    add_block(2, common_payload)

    # Block 3: PAGES
    add_block(3, page_name.encode("ascii") + b"\x00")

    # Block 4: CHARS (20 bytes per char)
    chars_payload = bytearray()
    for c in chars:
        chars_payload.extend(
            struct.pack(
                "<IHHHHhhhBB",
                c["id"],
                c["x"],
                c["y"],
                c["width"],
                c["height"],
                c["xoffset"],
                c["yoffset"],
                c["xadvance"],
                0,   # page
                15,  # chnl (RGBA)
            )
        )
    add_block(4, bytes(chars_payload))
    return bytes(buf)


def generate(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    font_path = find_serif_bold_font()
    font = calibrate_font(font_path)

    _, top_a, _, bot_a = font.getbbox("A", anchor="ls")
    adv_a = font.getlength("A")
    adv_scale = HUD_ADVANCE_A / adv_a

    # Build RGB=(255,255,255) everywhere with alpha from mask so PS2 8-bit palette has <= 256 colors.
    alpha_atlas = Image.new("L", (ATLAS_W, ATLAS_H), 0)
    chars_meta: list[dict[str, int]] = []
    aliases: dict[str, int] = {}

    cur_x = PAD
    cur_y = PAD
    row_h = 0

    for ch, cp1254_code in TURKISH_CHARS:
        mask, xoff, yoff_rel, adv = render_glyph_mask(font, ch)
        gw, gh = mask.size
        if cur_x + gw + PAD > ATLAS_W:
            cur_x = PAD
            cur_y += row_h + PAD
            row_h = 0
        if cur_y + gh + PAD > ATLAS_H:
            raise RuntimeError(f"Atlas {ATLAS_W}x{ATLAS_H} too small at char {ch!r}")

        alpha_atlas.paste(mask, (cur_x, cur_y))
        row_h = max(row_h, gh)

        xadvance = max(gw + xoff + 3, round(adv * adv_scale))
        yoffset = COMMON_BASE + yoff_rel
        chars_meta.append(
            {
                "char": ch,
                "id": ord(ch),
                "cp1254": cp1254_code,
                "x": cur_x,
                "y": cur_y,
                "width": gw,
                "height": gh,
                "xoffset": xoff,
                "yoffset": yoffset,
                "xadvance": xadvance,
                "y_top_ps2": -COMMON_BASE + yoffset,
                "y_bot_ps2": -COMMON_BASE + yoffset + gh,
            }
        )
        aliases[ch] = cp1254_code
        cur_x += gw + PAD

    white = Image.new("RGB", (ATLAS_W, ATLAS_H), (255, 255, 255))
    rgba_atlas = Image.merge("RGBA", (*white.split(), alpha_atlas))

    unique_colors = len(rgba_atlas.getcolors(maxcolors=512) or [])
    if unique_colors == 0 or unique_colors > 256:
        raise RuntimeError(f"Expected <= 256 unique RGBA colors in atlas, got {unique_colors}")

    png_path = out_dir / "trf0.png"
    fnt_path = out_dir / "trf0.fnt"
    zip_path = out_dir / "trf0.zip"
    aliases_path = out_dir / "font_aliases_tr.cfg"
    preview_path = out_dir / "trf0_preview.png"

    rgba_atlas.save(png_path, format="PNG")
    fnt_bytes = build_bmfont_binary(
        font_name=font_path.stem,
        line_height=64,
        base=COMMON_BASE,
        scale_w=ATLAS_W,
        scale_h=ATLAS_H,
        page_name="trf0.png",
        chars=chars_meta,
    )
    fnt_path.write_bytes(fnt_bytes)

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(fnt_path, arcname="trf0.fnt")
        zf.write(png_path, arcname="trf0.png")

    aliases_path.write_text(json.dumps(aliases, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # Build dark-background preview showing atlas + baseline-aligned sample Turkish text
    prev = Image.new("RGBA", (820, 260), (24, 24, 28, 255))
    prev.alpha_composite(rgba_atlas, (16, 16))
    pdraw = ImageDraw.Draw(prev)
    pdraw.rectangle([15, 15, 16 + ATLAS_W, 16 + ATLAS_H], outline=(90, 140, 220, 255), width=1)

    baseline_y = 220
    pdraw.line([(16, baseline_y), (804, baseline_y)], fill=(200, 160, 40, 255), width=1)
    pdraw.line([(16, baseline_y - 40), (804, baseline_y - 40)], fill=(70, 110, 70, 255), width=1)
    cursor_x = 24
    for meta in chars_meta:
        glyph = rgba_atlas.crop((meta["x"], meta["y"], meta["x"] + meta["width"], meta["y"] + meta["height"]))
        gx = cursor_x + meta["xoffset"]
        gy = baseline_y + meta["y_top_ps2"]
        prev.alpha_composite(glyph, (gx, gy))
        cursor_x += meta["xadvance"] + 4

    prev.save(preview_path, format="PNG")

    print(f"Font: {font_path} (size={font.size}, A_height={bot_a - top_a}, adv_A={adv_a:.1f} -> scale={adv_scale:.3f})")
    print(f"Atlas: {png_path} ({ATLAS_W}x{ATLAS_H}), unique RGBA colors={unique_colors}")
    print(f"Created: {fnt_path}, {zip_path}, {aliases_path}, {preview_path}")
    for m in chars_meta:
        print(
            f"  {m['char']} (U+{m['id']:04X} -> 0x{m['cp1254']:02X}): "
            f"atlas=({m['x']},{m['y']} {m['width']}x{m['height']}) "
            f"ps2_y=[{m['y_top_ps2']}..{m['y_bot_ps2']}] xadv={m['xadvance']}"
        )


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "translations" / "trfont"
    generate(out)
