#!/usr/bin/env python3
"""Surgical PS2 .PSS/.PSW Turkish subtitle burner and Sony 16 KiB-pack MPEG-2 PS remuxer."""

from __future__ import annotations

import argparse
import hashlib
import math
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

PACK_SIZE = 16384
SLOT_SIZES_PACK0 = (4096, 4096, 4096, 4067)
SLOT_SIZES_NORMAL = (4096, 4096, 4096, 4082)
TICKS_PER_FRAME = 3003  # 90000 / (30000/1001)
PCM_BYTES_PER_SEC = 192000  # 48000 Hz * 2 ch * 2 bytes
VBV_BUFFER_SIZE = 1835008
AUDIO_SUBHEADER = b"\xff\xa0\x00\x00"
PACK_MUX_RATE = 23840
PSS_MAGIC = b"\x00\x00\x01\xba"
PSS_END_CODE = b"\x00\x00\x01\xb9"
M2V_SEQ_END = b"\x00\x00\x01\xb7"

SRT_TIME_RE = re.compile(
    r"^\s*(\d{2}):(\d{2}):(\d{2})[,.](\d{3})\s*-->\s*(\d{2}):(\d{2}):(\d{2})[,.](\d{3})"
)


@dataclass(frozen=True)
class DemuxedPss:
    orig_size: int
    sys_header_bytes: bytes
    mux_rate: int
    first_e0_pts: int
    first_e0_dts: int
    first_bd_pts: int
    first_e0_extra_hdr: bytes
    e0_bytes: bytes
    bd_bytes: bytes
    orig_frame_count: int
    initial_video_slots: int


@dataclass(frozen=True)
class SrtCue:
    index: int
    start_ms: int
    end_ms: int
    text: str


@dataclass(frozen=True)
class AccessUnit:
    decode_idx: int
    offset: int
    temporal_ref: int
    picture_type: int
    dts: int
    pts: int


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _decode_pts_dts(buf: bytes) -> int:
    return (
        (((buf[0] >> 1) & 0x07) << 30)
        | (buf[1] << 22)
        | (((buf[2] >> 1) & 0x7F) << 15)
        | (buf[3] << 7)
        | (buf[4] >> 1)
    )


def _encode_ts(prefix_nibble: int, ts: int) -> bytes:
    return bytes(
        [
            ((prefix_nibble & 0x0F) << 4) | (((ts >> 30) & 0x07) << 1) | 0x01,
            (ts >> 22) & 0xFF,
            (((ts >> 15) & 0x7F) << 1) | 0x01,
            (ts >> 7) & 0xFF,
            ((ts & 0x7F) << 1) | 0x01,
        ]
    )


def _decode_scr(buf: bytes) -> tuple[int, int]:
    base = (
        (((buf[0] >> 3) & 0x07) << 30)
        | ((buf[0] & 0x03) << 28)
        | (buf[1] << 20)
        | (((buf[2] >> 3) & 0x1F) << 15)
        | ((buf[2] & 0x03) << 13)
        | (buf[3] << 5)
        | ((buf[4] >> 3) & 0x1F)
    )
    ext = ((buf[4] & 0x03) << 7) | ((buf[5] >> 1) & 0x7F)
    return base, ext


def _encode_pack_header(scr_base: int, mux_rate: int = PACK_MUX_RATE, scr_ext: int = 0) -> bytes:
    scr_bytes = bytes(
        [
            0x44 | (((scr_base >> 30) & 0x07) << 3) | ((scr_base >> 28) & 0x03),
            (scr_base >> 20) & 0xFF,
            0x04 | (((scr_base >> 15) & 0x1F) << 3) | ((scr_base >> 13) & 0x03),
            (scr_base >> 5) & 0xFF,
            0x04 | ((scr_base & 0x1F) << 3) | ((scr_ext >> 7) & 0x03),
            0x01 | ((scr_ext & 0x7F) << 1),
        ]
    )
    mux_bytes = bytes(
        [
            (mux_rate >> 14) & 0xFF,
            (mux_rate >> 6) & 0xFF,
            ((mux_rate & 0x3F) << 2) | 0x03,
            0xF8,  # 5 reserved 1-bits + 0 stuffing bytes
        ]
    )
    return PSS_MAGIC + scr_bytes + mux_bytes


def count_m2v_frames(m2v: bytes) -> int:
    count = 0
    pos = 0
    while True:
        idx = m2v.find(b"\x00\x00\x01\x00", pos)
        if idx == -1:
            return count
        count += 1
        pos = idx + 4


def verify_m2v_sequence_ext(m2v: bytes) -> tuple[int, int]:
    """Verify progressive_seq == 1 in Sequence Extension (0xB5 ext_id=1) and return (w, h)."""
    seq_idx = m2v.find(b"\x00\x00\x01\xb3")
    if seq_idx == -1 or seq_idx + 12 > len(m2v):
        raise ValueError("Missing MPEG-2 Sequence Header (0xB3)")
    width = (m2v[seq_idx + 4] << 4) | (m2v[seq_idx + 5] >> 4)
    height = ((m2v[seq_idx + 5] & 0x0F) << 8) | m2v[seq_idx + 6]

    pos = seq_idx + 4
    while True:
        idx = m2v.find(b"\x00\x00\x01\xb5", pos)
        if idx == -1 or idx + 10 > len(m2v):
            raise ValueError("Missing MPEG-2 Sequence Extension (0xB5 id=1)")
        ext_id = m2v[idx + 4] >> 4
        if ext_id == 1:
            progressive_seq = (m2v[idx + 5] >> 3) & 1
            if progressive_seq != 1:
                raise ValueError(f"Expected progressive_seq=1 in .m2v, got {progressive_seq}")
            return width, height
        pos = idx + 4


def demux_pss(pss_path: Path) -> DemuxedPss:
    data = pss_path.read_bytes()
    orig_size = len(data)
    if data[:4] != PSS_MAGIC:
        raise ValueError(f"{pss_path} does not start with PS2 PSS magic 000001ba")

    pos = 0
    sys_header_bytes = b""
    mux_rate = PACK_MUX_RATE
    first_e0_pts: int | None = None
    first_e0_dts: int | None = None
    first_bd_pts: int | None = None
    first_e0_extra_hdr = b""
    e0_bytes = bytearray()
    bd_bytes = bytearray()
    initial_video_slots = 0
    seen_bd = False
    reached_end = False

    while pos < orig_size:
        if pos + 4 > orig_size or data[pos : pos + 3] != b"\x00\x00\x01":
            raise ValueError(f"Sync error parsing {pss_path} at byte {pos}")
        code = data[pos + 3]
        if code == 0xBA:
            if pos == 0:
                mux_rate = (data[pos + 10] << 14) | (data[pos + 11] << 6) | (data[pos + 12] >> 2)
            stuff = data[pos + 13] & 0x07
            pos += 14 + stuff
        elif code == 0xB9:
            pos += 4
            reached_end = True
            break
        else:
            pes_len = struct.unpack_from(">H", data, pos + 4)[0]
            total_pkt = 6 + pes_len
            if pos + total_pkt > orig_size:
                raise ValueError(f"Truncated packet 0x{code:02x} at byte {pos}")
            if code == 0xBB:
                if not sys_header_bytes:
                    sys_header_bytes = data[pos : pos + total_pkt]
            elif code in (0xE0, 0xBD):
                f2 = data[pos + 7]
                hlen = data[pos + 8]
                pts = _decode_pts_dts(data[pos + 9 : pos + 14]) if (f2 & 0x80) and hlen >= 5 else None
                dts = _decode_pts_dts(data[pos + 14 : pos + 19]) if (f2 & 0xC0) == 0xC0 and hlen >= 10 else None
                payload = data[pos + 9 + hlen : pos + total_pkt]
                if code == 0xE0:
                    if first_e0_pts is None:
                        if pts is None:
                            raise ValueError("First 0xE0 packet missing PTS")
                        first_e0_pts = pts
                        first_e0_dts = dts if dts is not None else pts
                        if dts is not None and hlen > 10:
                            first_e0_extra_hdr = data[pos + 19 : pos + 9 + hlen]
                        elif dts is None and (f2 & 0x01) and hlen > 5:
                            first_e0_extra_hdr = data[pos + 14 : pos + 9 + hlen]
                    if not seen_bd:
                        initial_video_slots += 1
                    e0_bytes.extend(payload)
                else:
                    seen_bd = True
                    if first_bd_pts is None:
                        if pts is None:
                            raise ValueError("First 0xBD packet missing PTS")
                        first_bd_pts = pts
                    if payload[:4] != AUDIO_SUBHEADER:
                        raise ValueError(f"Unexpected 0xBD subheader {payload[:4].hex()}")
                    bd_bytes.extend(payload[4:])
            pos += total_pkt

    if not reached_end or pos != orig_size:
        raise ValueError(f"{pss_path} did not end cleanly at 0x000001B9 ({pos}/{orig_size})")
    if not sys_header_bytes or first_e0_pts is None or first_e0_dts is None or first_bd_pts is None:
        raise ValueError(f"{pss_path} missing required PS headers or timestamps")

    e0_raw = bytes(e0_bytes)
    return DemuxedPss(
        orig_size=orig_size,
        sys_header_bytes=sys_header_bytes,
        mux_rate=mux_rate,
        first_e0_pts=first_e0_pts,
        first_e0_dts=first_e0_dts,
        first_bd_pts=first_bd_pts,
        first_e0_extra_hdr=first_e0_extra_hdr,
        e0_bytes=e0_raw,
        bd_bytes=bytes(bd_bytes),
        orig_frame_count=count_m2v_frames(e0_raw),
        initial_video_slots=initial_video_slots,
    )


def parse_srt(srt_path: Path) -> list[SrtCue]:
    raw = srt_path.read_text(encoding="utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
    cues: list[SrtCue] = []
    for block in re.split(r"\n{2,}", raw.strip()):
        lines = [line.rstrip() for line in block.split("\n") if line.strip() != ""]
        if len(lines) < 2:
            continue
        time_idx = 1 if lines[0].strip().isdigit() else 0
        m = SRT_TIME_RE.match(lines[time_idx])
        if not m:
            continue
        sh, sm, ss, sms, eh, em, es, ems = (int(g) for g in m.groups())
        start_ms = ((sh * 3600 + sm * 60 + ss) * 1000) + sms
        end_ms = ((eh * 3600 + em * 60 + es) * 1000) + ems
        text = "\\N".join(lines[time_idx + 1 :])
        if text:
            idx = int(lines[0].strip()) if time_idx == 1 else len(cues) + 1
            cues.append(SrtCue(index=idx, start_ms=start_ms, end_ms=end_ms, text=text))
    if not cues:
        raise ValueError(f"No subtitle cues parsed from {srt_path}")
    return cues


def _format_ass_time(ms: int) -> str:
    cs = max(0, round(ms / 10.0))
    hours, rem = divmod(cs, 360000)
    mins, rem = divmod(rem, 6000)
    secs, centis = divmod(rem, 100)
    return f"{hours}:{mins:02d}:{secs:02d}.{centis:02d}"


def srt_to_ass(srt_path: Path, ass_path: Path, mode: str) -> None:
    if mode not in {"4x3", "16x9"}:
        raise ValueError(f"Unsupported aspect mode: {mode!r}")
    cues = parse_srt(srt_path)
    if mode == "4x3":
        fontsize, scalex = 24, 100
    else:
        fontsize, scalex = 25, 75

    header = (
        "[Script Info]\n"
        "ScriptType: v4.00+\n"
        "PlayResX: 640\n"
        "PlayResY: 480\n"
        "WrapStyle: 2\n"
        "ScaledBorderAndShadow: yes\n"
        "\n"
        "[V4+ Styles]\n"
        "Format: Name, Fontname, Fontsize, PrimaryColour, SecondaryColour, OutlineColour, BackColour, "
        "Bold, Italic, Underline, StrikeOut, ScaleX, ScaleY, Spacing, Angle, BorderStyle, Outline, "
        "Shadow, Alignment, MarginL, MarginR, MarginV, Encoding\n"
        f"Style: Default,Noto Sans,{fontsize},&H00FFFFFF,&H000000FF,&H00000000,&H80000000,"
        f"-1,0,0,0,{scalex},100,0,0,1,2.2,1.2,2,36,36,50,1\n"
        "\n"
        "[Events]\n"
        "Format: Layer, Start, End, Style, Name, MarginL, MarginR, MarginV, Effect, Text\n"
    )
    events = [
        f"Dialogue: 0,{_format_ass_time(c.start_ms)},{_format_ass_time(c.end_ms)},Default,,0,0,0,,{c.text}"
        for c in cues
    ]
    ass_path.write_text(header + "\n".join(events) + "\n", encoding="utf-8")


def _escape_ffmpeg_filter_path(path: Path) -> str:
    return str(path).replace("\\", "\\\\").replace(":", "\\:").replace("'", "\\'")


def _run_ffmpeg_m2v(
    orig_m2v: Path,
    ass_path: Path,
    out_m2v: Path,
    bitrate_k: int,
    fonts_dir: Path | None = None,
    maxrate_k: int = 7500,
    bufsize: int = VBV_BUFFER_SIZE,
    b_frames: int = 2,
) -> bytes:
    ass_escaped = _escape_ffmpeg_filter_path(ass_path)
    if fonts_dir is not None:
        fonts_escaped = _escape_ffmpeg_filter_path(fonts_dir)
        ass_filter = f"ass=filename='{ass_escaped}':fontsdir='{fonts_escaped}'"
    else:
        ass_filter = f"ass='{ass_escaped}'"
    vf = f"{ass_filter},drawbox=x=0:y=448:w=640:h=32:color=black@1:t=fill"
    cmd = [
        "ffmpeg",
        "-y",
        "-v",
        "error",
        "-threads",
        "0",
        "-r",
        "30000/1001",
        "-i",
        str(orig_m2v),
        "-vf",
        vf,
        "-threads",
        "0",
        "-c:v",
        "mpeg2video",
        "-profile:v",
        "4",
        "-level:v",
        "8",
        "-pix_fmt",
        "yuv420p",
        "-s",
        "640x480",
        "-aspect",
        "4:3",
        "-r",
        "30000/1001",
        "-g",
        "15",
        "-bf",
        str(b_frames),
        "-flags",
        "+cgop",
        "-sc_threshold",
        "1000000000",
        "-b:v",
        f"{bitrate_k}k",
        "-maxrate",
        f"{maxrate_k}k",
        "-bufsize",
        str(bufsize),
        "-dc",
        "10",
        "-mbd",
        "rd",
        "-trellis",
        "1",
        "-an",
        "-f",
        "mpeg2video",
        str(out_m2v),
    ]
    subprocess.run(cmd, check=True)
    m2v = out_m2v.read_bytes()
    if not m2v.endswith(M2V_SEQ_END):
        m2v += M2V_SEQ_END
    return m2v


def encode_subtitled_m2v(
    demux: DemuxedPss,
    srt_path: Path,
    mode: str,
    work_dir: Path,
    fonts_dir: Path | None = None,
    max_e0_bytes: int | None = None,
) -> bytes:
    orig_m2v = work_dir / "orig.m2v"
    ass_path = work_dir / "subs.ass"
    out_m2v = work_dir / "subtitled.m2v"

    orig_m2v.write_bytes(demux.e0_bytes)
    srt_to_ass(srt_path, ass_path, mode)

    hard_cap = len(demux.e0_bytes) if max_e0_bytes is None else min(len(demux.e0_bytes), max_e0_bytes)
    soft_limit = hard_cap - min(65536, hard_cap // 8)
    duration_sec = demux.orig_frame_count * (1001.0 / 30000.0)
    raw_kbps = int((hard_cap * 8.0 / duration_sec) * 0.90 / 1000.0)
    target_kbps = max(900, min(3600, raw_kbps))
    b_frames = 2 if (demux.first_e0_pts - demux.first_e0_dts) >= TICKS_PER_FRAME else 0

    m2v = b""
    for factor, maxrate_mult, buf_div in (
        (1.00, None, 1),
        (0.85, 1.15, 1),
        (0.72, 1.00, 1),
        (0.60, 1.00, 2),
        (0.45, 1.00, 2),
    ):
        attempt_kbps = max(400, int(target_kbps * factor))
        maxrate_k = 7500 if maxrate_mult is None else min(7500, max(attempt_kbps, int(attempt_kbps * maxrate_mult)))
        bufsize = VBV_BUFFER_SIZE // buf_div
        m2v = _run_ffmpeg_m2v(
            orig_m2v,
            ass_path,
            out_m2v,
            attempt_kbps,
            fonts_dir=fonts_dir,
            maxrate_k=maxrate_k,
            bufsize=bufsize,
            b_frames=b_frames,
        )
        if len(m2v) <= soft_limit:
            break

    if len(m2v) > hard_cap:
        raise ValueError(
            f"Encoded .m2v ({len(m2v):,} bytes) exceeds allowed video cap ({hard_cap:,} bytes)"
        )
    frame_count = count_m2v_frames(m2v)
    if frame_count != demux.orig_frame_count:
        raise ValueError(f"Frame count mismatch: expected {demux.orig_frame_count}, got {frame_count}")
    w, h = verify_m2v_sequence_ext(m2v)
    if (w, h) != (640, 480):
        raise ValueError(f"Unexpected encoded dimensions {w}x{h}")
    return m2v


def parse_m2v_access_units(m2v: bytes, first_pts: int, first_dts: int) -> list[AccessUnit]:
    aus: list[AccessUnit] = []
    gop_base_frame = 0
    pos = 0
    while True:
        idx = m2v.find(b"\x00\x00\x01", pos)
        if idx == -1 or idx + 6 > len(m2v):
            break
        code = m2v[idx + 3]
        if code == 0xB8:
            gop_base_frame = len(aus)
        elif code == 0x00:
            tr = (m2v[idx + 4] << 2) | (m2v[idx + 5] >> 6)
            ptype = (m2v[idx + 5] >> 3) & 0x07
            decode_idx = len(aus)
            display_idx = gop_base_frame + tr
            dts = first_dts + decode_idx * TICKS_PER_FRAME
            pts = first_pts + display_idx * TICKS_PER_FRAME
            if pts < dts:
                raise ValueError(f"Frame {decode_idx} has PTS {pts} < DTS {dts} (tr={tr}, ptype={ptype})")
            aus.append(
                AccessUnit(
                    decode_idx=decode_idx,
                    offset=idx,
                    temporal_ref=tr,
                    picture_type=ptype,
                    dts=dts,
                    pts=pts,
                )
            )
        pos = idx + 4

    display_order = sorted(
        (au.pts - first_pts) // TICKS_PER_FRAME for au in aus
    )
    if display_order != list(range(len(aus))):
        raise ValueError("M2V display order is not a valid permutation of 0..N-1")
    return aus


def build_padding_packet(total_bytes: int) -> bytes:
    if total_bytes < 6:
        raise ValueError(f"Cannot build MPEG-2 padding PES smaller than 6 bytes (got {total_bytes})")
    pes_len = total_bytes - 6
    return b"\x00\x00\x01\xbe" + struct.pack(">H", pes_len) + (b"\xff" * pes_len)


def build_pes_slot(
    stream_id: int,
    slot_size: int,
    payload: bytes,
    pts: int | None,
    dts: int | None,
    extra_hdr: bytes = b"",
    sub_header: bytes = b"",
) -> bytes:
    """Build a PES packet (plus optional 0xBE padding) matching an exact slot size."""
    if pts is not None and dts is not None and pts != dts:
        f2 = 0xC0 | (0x01 if extra_hdr else 0x00)
        ts_bytes = _encode_ts(3, pts) + _encode_ts(1, dts)
        min_hlen = 10 + len(extra_hdr)
    elif pts is not None:
        f2 = 0x80 | (0x01 if extra_hdr else 0x00)
        ts_bytes = _encode_ts(2, pts)
        min_hlen = 10 + len(extra_hdr)
    else:
        f2 = 0x01 if extra_hdr else 0x00
        ts_bytes = b""
        min_hlen = 10 + len(extra_hdr)

    base_overhead = 9 + min_hlen + len(sub_header)
    if len(payload) > slot_size - base_overhead:
        raise ValueError(f"Payload ({len(payload)}) exceeds slot capacity ({slot_size - base_overhead})")

    used = base_overhead + len(payload)
    leftover = slot_size - used
    extra_stuffing = leftover if 1 <= leftover <= 5 else 0
    hlen = min_hlen + extra_stuffing
    stuffing_len = hlen - len(ts_bytes) - len(extra_hdr)
    pes_header = (
        bytes([0x00, 0x00, 0x01, stream_id])
        + struct.pack(">H", (3 + hlen + len(sub_header) + len(payload)))
        + bytes([0x83, f2, hlen])
        + ts_bytes
        + (b"\xff" * stuffing_len)
        + extra_hdr
        + sub_header
    )
    pkt = pes_header + payload
    if len(pkt) < slot_size:
        pkt += build_padding_packet(slot_size - len(pkt))
    assert len(pkt) == slot_size
    return pkt


def mux_pss(demux: DemuxedPss, new_m2v: bytes) -> bytes:
    aus = parse_m2v_access_units(new_m2v, demux.first_e0_pts, demux.first_e0_dts)
    au_cursor = 0
    current_e0_dts = demux.first_e0_dts

    e0_pos = 0
    bd_pos = 0
    slot_counter = 0
    prev_scr = 0
    out = bytearray()

    pack_idx = 0
    while e0_pos < len(new_m2v) or bd_pos < len(demux.bd_bytes):
        slots = SLOT_SIZES_PACK0 if pack_idx == 0 else SLOT_SIZES_NORMAL
        pack_packets: list[bytes] = []
        pack_timestamps: list[int] = []

        for slot_size in slots:
            if e0_pos >= len(new_m2v) and bd_pos >= len(demux.bd_bytes):
                break

            next_bd_pts = demux.first_bd_pts + round(bd_pos * 90000 / PCM_BYTES_PER_SEC)
            next_e0_dts = aus[au_cursor].dts if au_cursor < len(aus) else current_e0_dts
            must_prebuffer_video = slot_counter < demux.initial_video_slots and e0_pos < len(new_m2v)
            send_audio = (
                not must_prebuffer_video
                and bd_pos < len(demux.bd_bytes)
                and (e0_pos >= len(new_m2v) or next_bd_pts <= next_e0_dts)
            )

            if send_audio:
                max_payload = slot_size - (9 + 10 + len(AUDIO_SUBHEADER))
                chunk = demux.bd_bytes[bd_pos : bd_pos + max_payload]
                pkt = build_pes_slot(
                    stream_id=0xBD,
                    slot_size=slot_size,
                    payload=chunk,
                    pts=next_bd_pts,
                    dts=None,
                    sub_header=AUDIO_SUBHEADER,
                )
                pack_packets.append(pkt)
                pack_timestamps.append(next_bd_pts)
                bd_pos += len(chunk)
            else:
                extra_hdr = demux.first_e0_extra_hdr if e0_pos == 0 else b""
                max_payload = slot_size - (9 + 10 + len(extra_hdr))
                chunk_end = min(len(new_m2v), e0_pos + max_payload)
                chunk = new_m2v[e0_pos:chunk_end]

                while au_cursor < len(aus) and aus[au_cursor].offset < e0_pos:
                    au_cursor += 1
                pkt_pts: int | None = None
                pkt_dts: int | None = None
                if au_cursor < len(aus) and aus[au_cursor].offset < chunk_end:
                    au = aus[au_cursor]
                    pkt_pts = au.pts
                    pkt_dts = au.dts
                    current_e0_dts = au.dts
                    pack_timestamps.append(au.dts if au.pts != au.dts else au.pts)
                    while au_cursor < len(aus) and aus[au_cursor].offset < chunk_end:
                        current_e0_dts = aus[au_cursor].dts
                        au_cursor += 1

                pkt = build_pes_slot(
                    stream_id=0xE0,
                    slot_size=slot_size,
                    payload=chunk,
                    pts=pkt_pts,
                    dts=pkt_dts,
                    extra_hdr=extra_hdr,
                )
                pack_packets.append(pkt)
                e0_pos = chunk_end

            slot_counter += 1

        if bd_pos == 0 and slot_counter <= demux.initial_video_slots:
            scr = 0
        else:
            candidates = list(pack_timestamps)
            if bd_pos < len(demux.bd_bytes):
                candidates.append(demux.first_bd_pts + round(bd_pos * 90000 / PCM_BYTES_PER_SEC))
            if au_cursor < len(aus):
                candidates.append(aus[au_cursor].dts)
            if candidates:
                min_ts = min(candidates)
                scr = max(prev_scr, max(0, min_ts - 7200))
            else:
                scr = prev_scr
        prev_scr = scr

        pack_body = bytearray()
        pack_body.extend(_encode_pack_header(scr, demux.mux_rate, 0))
        if pack_idx == 0:
            pack_body.extend(demux.sys_header_bytes)
        for pkt in pack_packets:
            pack_body.extend(pkt)
        if len(pack_body) < PACK_SIZE:
            pack_body.extend(build_padding_packet(PACK_SIZE - len(pack_body)))
        if len(pack_body) != PACK_SIZE:
            raise AssertionError(f"Pack {pack_idx} size {len(pack_body)} != {PACK_SIZE}")
        out.extend(pack_body)
        pack_idx += 1

    out.extend(PSS_END_CODE)
    return bytes(out)


def verify_patched_pss(out_path: Path, orig_demux: DemuxedPss, allocated_bytes: int | None = None) -> dict[str, object]:
    data = out_path.read_bytes()
    total = len(data)
    if allocated_bytes is not None and total > allocated_bytes:
        raise ValueError(f"{out_path} ({total:,} bytes) exceeds allocated slot ({allocated_bytes:,} bytes)")
    if not data.endswith(PSS_END_CODE):
        raise ValueError(f"{out_path} missing final 0x000001B9 end code")
    if (total - 4) % PACK_SIZE != 0:
        raise ValueError(f"{out_path} body size {total - 4} is not a multiple of {PACK_SIZE}")

    pos = 0
    prev_scr = -1
    pack_count = 0
    e0_out = bytearray()
    bd_out = bytearray()
    min_scr_margin: int | None = None

    while pos < total - 4:
        if data[pos : pos + 4] != PSS_MAGIC:
            raise ValueError(f"Pack {pack_count} missing 0xBA header at offset {pos}")
        scr_base, _ = _decode_scr(data[pos + 4 : pos + 10])
        if scr_base < prev_scr:
            raise ValueError(f"Non-monotonic SCR at pack {pack_count}: {scr_base} < {prev_scr}")
        prev_scr = scr_base

        pack_end = pos + PACK_SIZE
        cur = pos + 14 + (data[pos + 13] & 0x07)
        while cur < pack_end:
            if data[cur : cur + 3] != b"\x00\x00\x01":
                raise ValueError(f"Lost PES sync inside pack {pack_count} at offset {cur}")
            code = data[cur + 3]
            pes_len = struct.unpack_from(">H", data, cur + 4)[0]
            pkt_end = cur + 6 + pes_len
            if pkt_end > pack_end:
                raise ValueError(f"PES 0x{code:02x} crosses pack {pack_count} boundary")
            if code in (0xE0, 0xBD):
                f2 = data[cur + 7]
                hlen = data[cur + 8]
                pts = _decode_pts_dts(data[cur + 9 : cur + 14]) if (f2 & 0x80) and hlen >= 5 else None
                dts = _decode_pts_dts(data[cur + 14 : cur + 19]) if (f2 & 0xC0) == 0xC0 and hlen >= 10 else None
                for ts in (pts, dts):
                    if ts is not None:
                        if scr_base > ts:
                            raise ValueError(f"SCR {scr_base} > packet TS {ts} in pack {pack_count}")
                        margin = ts - scr_base
                        min_scr_margin = margin if min_scr_margin is None else min(min_scr_margin, margin)
                payload = data[cur + 9 + hlen : pkt_end]
                if code == 0xE0:
                    e0_out.extend(payload)
                else:
                    if payload[:4] != AUDIO_SUBHEADER:
                        raise ValueError(f"Corrupt 0xBD subheader at {cur}")
                    bd_out.extend(payload[4:])
            cur = pkt_end
        if cur != pack_end:
            raise ValueError(f"Pack {pack_count} length mismatch ({cur} != {pack_end})")
        pos = pack_end
        pack_count += 1

    if sha256_bytes(bytes(bd_out)) != sha256_bytes(orig_demux.bd_bytes):
        raise ValueError("Re-extracted audio payload SHA-256 does not match original lossless PCM")
    if count_m2v_frames(bytes(e0_out)) != orig_demux.orig_frame_count:
        raise ValueError("Re-extracted video frame count mismatch")

    # Decode verification via ffmpeg + frame count via ffprobe
    subprocess.run(
        ["ffmpeg", "-v", "error", "-i", str(out_path), "-f", "null", "-"],
        check=True,
    )
    nb_frames_raw = subprocess.check_output(
        [
            "ffprobe",
            "-v",
            "error",
            "-count_frames",
            "-select_streams",
            "v:0",
            "-show_entries",
            "stream=nb_read_frames",
            "-of",
            "default=nokey=1:noprint_wrappers=1",
            str(out_path),
        ],
        text=True,
    ).strip()
    decoded_frames = int(nb_frames_raw)
    if decoded_frames != orig_demux.orig_frame_count:
        raise ValueError(f"ffprobe decoded {decoded_frames} frames, expected {orig_demux.orig_frame_count}")

    return {
        "orig_size": orig_demux.orig_size,
        "patched_size": total,
        "packs": pack_count,
        "decoded_frames": decoded_frames,
        "audio_sha256": sha256_bytes(bytes(bd_out)),
        "min_scr_margin": min_scr_margin,
    }


def patch_pss_file(
    orig_pss: Path,
    srt_path: Path,
    out_pss: Path,
    mode: str,
    allocated_bytes: int | None = None,
    fonts_dir: Path | None = None,
) -> dict[str, object]:
    demux = demux_pss(orig_pss)
    orig_pss_bytes = orig_pss.stat().st_size
    max_e0_bytes: int | None = None
    if allocated_bytes is not None and allocated_bytes < orig_pss_bytes:
        headroom = min(65536, max(16384, len(demux.e0_bytes) // 8))
        max_e0_bytes = len(demux.e0_bytes) - (orig_pss_bytes - allocated_bytes) - headroom
        if max_e0_bytes <= 0:
            raise ValueError(
                f"Allocated slot ({allocated_bytes:,} bytes) too small for {orig_pss.name} audio/pack overhead"
            )
    with tempfile.TemporaryDirectory() as tmp:
        new_m2v = encode_subtitled_m2v(
            demux,
            srt_path,
            mode,
            Path(tmp),
            fonts_dir=fonts_dir,
            max_e0_bytes=max_e0_bytes,
        )
    muxed = mux_pss(demux, new_m2v)
    out_pss.parent.mkdir(parents=True, exist_ok=True)
    out_pss.write_bytes(muxed)
    report = verify_patched_pss(out_pss, demux, allocated_bytes=allocated_bytes)
    report["orig_video_bytes"] = len(demux.e0_bytes)
    report["patched_video_bytes"] = len(new_m2v)
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Patch a PS2 GoW .PSS/.PSW cutscene with burned-in Turkish subtitles")
    parser.add_argument("--input", required=True, help="Input original .PSS or .PSW path")
    parser.add_argument("--srt", required=True, help="Input UTF-8 .srt subtitle file")
    parser.add_argument("--output", required=True, help="Output patched .PSS or .PSW path")
    parser.add_argument("--mode", required=True, choices=("4x3", "16x9"), help="Display mode (4x3 for .PSS, 16x9 for .PSW)")
    parser.add_argument("--allocated-bytes", type=int, default=None, help="Optional sector-aligned slot cap from manifest.json")
    parser.add_argument("--fonts-dir", default=None, help="Optional directory containing bundled TrueType fonts (e.g. NotoSans-Bold.ttf)")
    args = parser.parse_args(argv)

    report = patch_pss_file(
        Path(args.input),
        Path(args.srt),
        Path(args.output),
        args.mode,
        allocated_bytes=args.allocated_bytes,
        fonts_dir=Path(args.fonts_dir) if args.fonts_dir else None,
    )
    print(
        f"Patched {args.output} ({args.mode}): "
        f"{report['orig_size']:,} -> {report['patched_size']:,} bytes, "
        f"packs={report['packs']}, frames={report['decoded_frames']}, "
        f"audio_sha256={report['audio_sha256']}, min_scr_margin={report['min_scr_margin']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
