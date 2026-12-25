#!/usr/bin/env python3
"""Extract lightweight speech-audit audio + exact frame/PTS metadata from GoW1 .PSS cutscenes."""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path
from typing import Callable

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import gow_iso_tool  # noqa: E402

PACK_SIZE = 16384
READ_BLOCK_SIZE = 65536
PSS_MAGIC = b"\x00\x00\x01\xba"
AUDIO_SUBHEADER = b"\xff\xa0\x00\x00"
NTSC_FPS = 30000.0 / 1001.0


def _decode_pts_dts(buf: bytes) -> int:
    return (
        (((buf[0] >> 1) & 0x07) << 30)
        | (buf[1] << 22)
        | (((buf[2] >> 1) & 0x7F) << 15)
        | (buf[3] << 7)
        | (buf[4] >> 1)
    )


def count_picture_start_codes(tail: bytes, payload: bytes) -> tuple[int, bytes]:
    """Count 0x00000100 MPEG-2 picture start codes across PES payload boundaries."""
    window = tail + payload
    count = 0
    pos = 0
    while True:
        idx = window.find(b"\x00\x00\x01\x00", pos)
        if idx == -1:
            break
        count += 1
        pos = idx + 4
    new_tail = window[-3:] if len(window) >= 3 else window
    return count, new_tail


def probe_ffmpeg_env() -> dict[str, object]:
    """Inspect available ffmpeg demuxers, encoders, and subtitle filters."""
    ver_out = subprocess.check_output(["ffmpeg", "-version"], text=True, stderr=subprocess.STDOUT)
    ver_line = ver_out.splitlines()[0].strip() if ver_out else "unknown"
    fmts = subprocess.check_output(["ffmpeg", "-hide_banner", "-formats"], text=True, stderr=subprocess.STDOUT)
    flts = subprocess.check_output(["ffmpeg", "-hide_banner", "-filters"], text=True, stderr=subprocess.STDOUT)
    encs = subprocess.check_output(["ffmpeg", "-hide_banner", "-encoders"], text=True, stderr=subprocess.STDOUT)

    def _has_token(blob: str, token: str) -> bool:
        return re.search(rf"(?m)^\s*[A-Z. ]+\b{re.escape(token)}\b", blob) is not None

    return {
        "ffmpeg_version": ver_line,
        "has_ads_demuxer": _has_token(fmts, "ads"),
        "has_subtitles_filter": _has_token(flts, "subtitles"),
        "has_ass_filter": _has_token(flts, "ass"),
        "has_mpeg2video_encoder": _has_token(encs, "mpeg2video"),
        "has_libmp3lame": _has_token(encs, "libmp3lame"),
        "has_aac": _has_token(encs, "aac"),
    }


def _ffprobe_duration(media_path: Path) -> float | None:
    try:
        out = subprocess.check_output(
            [
                "ffprobe",
                "-v",
                "error",
                "-show_entries",
                "format=duration",
                "-of",
                "default=nokey=1:noprint_wrappers=1",
                str(media_path),
            ],
            text=True,
        ).strip()
        return round(float(out), 3) if out else None
    except Exception:
        return None


def _encode_audit_audio(
    bd_buf: bytes,
    out_audio_base: Path,
    prefer_mp3: bool,
    prefer_aac: bool,
) -> tuple[Path | None, str | None]:
    if not bd_buf:
        return None, "No 0xBD audio payload"
    if not bd_buf.startswith(b"SShd"):
        return None, f"Unexpected 0xBD magic {bd_buf[:4].hex()} (expected SShd)"

    codecs: list[tuple[str, list[str]]] = []
    if prefer_mp3:
        codecs.append((".mp3", ["-c:a", "libmp3lame", "-b:a", "24k"]))
    if prefer_aac:
        codecs.append((".m4a", ["-c:a", "aac", "-b:a", "24k"]))
    if not codecs:
        codecs = [(".mp3", ["-c:a", "libmp3lame", "-b:a", "24k"]), (".m4a", ["-c:a", "aac", "-b:a", "24k"])]

    last_err = ""
    out_audio_base.parent.mkdir(parents=True, exist_ok=True)
    for ext, codec_args in codecs:
        target = out_audio_base.with_suffix(ext)
        tmp_target = out_audio_base.with_name(f".{out_audio_base.name}.tmp{ext}")
        cmd = [
            "ffmpeg",
            "-v",
            "error",
            "-y",
            "-f",
            "ads",
            "-i",
            "pipe:0",
            "-ac",
            "1",
            "-ar",
            "16000",
            *codec_args,
            str(tmp_target),
        ]
        proc = subprocess.run(cmd, input=bd_buf, capture_output=True)
        if proc.returncode == 0 and tmp_target.is_file() and tmp_target.stat().st_size > 0:
            os.replace(tmp_target, target)
            return target, None
        if tmp_target.exists():
            tmp_target.unlink()
        last_err = proc.stderr.decode("utf-8", errors="replace").strip() or f"exit {proc.returncode}"

    return None, f"Audio encode failed: {last_err}"


def extract_pss_stream(
    read_chunk_fn: Callable[[int, int], bytes],
    total_size: int,
    out_audio_base: Path,
    prefer_mp3: bool = True,
    prefer_aac: bool = True,
) -> dict[str, object]:
    """Stream-demux a PS2 .PSS file into video frame/PTS metadata and compressed speech audit audio."""
    if total_size < 14:
        raise ValueError(f"PSS stream too small ({total_size} bytes)")

    buf = bytearray()
    buf_off = 0
    read_cursor = 0

    def ensure(needed: int) -> bool:
        nonlocal buf, buf_off, read_cursor
        if buf_off > 32768:
            del buf[:buf_off]
            buf_off = 0
        avail = len(buf) - buf_off
        while avail < needed and read_cursor < total_size:
            to_read = min(max(READ_BLOCK_SIZE, needed - avail), total_size - read_cursor)
            chunk = read_chunk_fn(read_cursor, to_read)
            if not chunk:
                break
            buf.extend(chunk)
            read_cursor += len(chunk)
            avail = len(buf) - buf_off
        return (len(buf) - buf_off) >= needed

    packs = 0
    frame_count = 0
    e0_tail = b""
    first_e0_pts: int | None = None
    first_bd_pts: int | None = None
    bd_buf = bytearray()
    subheaders: set[str] = set()
    note: str | None = None

    while ensure(4):
        if buf[buf_off : buf_off + 3] != b"\x00\x00\x01":
            raise ValueError(f"Lost MPEG-PS sync inside PSS stream at byte ~{read_cursor - (len(buf) - buf_off)}")
        code = buf[buf_off + 3]
        if code == 0xBA:
            if not ensure(14):
                raise EOFError("Truncated pack header (0xBA)")
            stuff = buf[buf_off + 13] & 0x07
            if not ensure(14 + stuff):
                raise EOFError("Truncated pack stuffing (0xBA)")
            buf_off += 14 + stuff
            packs += 1
        elif code == 0xB9:
            buf_off += 4
            break
        else:
            if not ensure(6):
                raise EOFError(f"Truncated PES header 0x{code:02X}")
            pes_len = struct.unpack_from(">H", buf, buf_off + 4)[0]
            total_pkt = 6 + pes_len
            if not ensure(total_pkt):
                raise EOFError(f"Truncated PES payload 0x{code:02X} ({total_pkt} bytes)")
            if code in (0xE0, 0xBD):
                f2 = buf[buf_off + 7]
                hlen = buf[buf_off + 8]
                pts = _decode_pts_dts(buf[buf_off + 9 : buf_off + 14]) if (f2 & 0x80) and hlen >= 5 else None
                payload = bytes(buf[buf_off + 9 + hlen : buf_off + total_pkt])
                if code == 0xE0:
                    if first_e0_pts is None and pts is not None:
                        first_e0_pts = pts
                    n_pics, e0_tail = count_picture_start_codes(e0_tail, payload)
                    frame_count += n_pics
                else:
                    if first_bd_pts is None and pts is not None:
                        first_bd_pts = pts
                    sub = payload[:4]
                    subheaders.add(sub.hex())
                    if sub == AUDIO_SUBHEADER:
                        bd_buf.extend(payload[4:])
            buf_off += total_pkt

    sshd_type: int | None = None
    sshd_rate: int | None = None
    sshd_channels: int | None = None
    sshd_interleave: int | None = None
    audio_duration_sec: float | None = None

    if len(bd_buf) >= 16 and bd_buf[:4] == b"SShd":
        sshd_sz = struct.unpack_from("<I", bd_buf, 4)[0]
        if sshd_sz >= 16 and len(bd_buf) >= 8 + sshd_sz:
            sshd_type, sshd_rate, sshd_channels, sshd_interleave = struct.unpack_from("<IIII", bd_buf, 8)
            ssbd_off = 8 + sshd_sz
            if len(bd_buf) >= ssbd_off + 8 and bd_buf[ssbd_off : ssbd_off + 4] == b"SSbd":
                ssbd_size = struct.unpack_from("<I", bd_buf, ssbd_off + 4)[0]
                if sshd_type == 1 and sshd_rate and sshd_channels:
                    audio_duration_sec = round(ssbd_size / float(sshd_rate * sshd_channels * 2), 3)

    audio_path, encode_note = _encode_audit_audio(
        bytes(bd_buf),
        out_audio_base,
        prefer_mp3=prefer_mp3,
        prefer_aac=prefer_aac,
    )
    if encode_note:
        note = encode_note
    if audio_path is not None and audio_duration_sec is None:
        audio_duration_sec = _ffprobe_duration(audio_path)

    return {
        "orig_size": total_size,
        "packs": packs,
        "frame_count": frame_count,
        "video_duration_sec": round(frame_count / NTSC_FPS, 3),
        "audio_bytes": len(bd_buf),
        "sshd_type": sshd_type,
        "sshd_rate": sshd_rate,
        "sshd_channels": sshd_channels,
        "sshd_interleave": sshd_interleave,
        "audio_duration_sec": audio_duration_sec,
        "first_e0_pts": first_e0_pts,
        "first_bd_pts": first_bd_pts,
        "audio_subheaders": sorted(subheaders),
        "audio_file": audio_path.name if audio_path is not None else None,
        "audio_mp3_bytes": audio_path.stat().st_size if audio_path is not None else 0,
        "note": note,
    }


def _atomic_write_json(path: Path, obj: object) -> None:
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def run_iso_audit(iso_path: Path, out_dir: Path, include_bonus: bool = False) -> dict[str, object]:
    out_dir.mkdir(parents=True, exist_ok=True)
    env_info = probe_ffmpeg_env()
    _atomic_write_json(out_dir / "termux_env.json", env_info)

    meta_path = out_dir / "audit_meta.json"
    meta: dict[str, object] = {}
    if meta_path.is_file():
        try:
            loaded = json.loads(meta_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                meta = loaded
        except Exception:
            meta = {}
    entries_meta: dict[str, dict[str, object]] = dict(meta.get("entries", {}))

    iso_size = iso_path.stat().st_size
    with iso_path.open("rb") as fh:
        layout, _toc_file, _toc_bytes, toc_entries, _sys_file, _sys_bytes = gow_iso_tool._load_core_metadata(
            fh, iso_size
        )

        selected: list[gow_iso_tool.TocEntry] = []
        seen_names: set[str] = set()
        for entry in toc_entries:
            up = entry.name.upper()
            if not up.endswith(".PSS"):
                continue
            if not include_bonus and up.startswith("BONUS"):
                continue
            if up in seen_names:
                continue
            seen_names.add(up)
            selected.append(entry)

        total_n = len(selected)
        prefer_mp3 = bool(env_info.get("has_libmp3lame"))
        prefer_aac = bool(env_info.get("has_aac"))

        for idx, entry in enumerate(selected, start=1):
            key = entry.name.upper()
            existing = entries_meta.get(key)
            if existing is not None:
                audio_rel = existing.get("audio_file")
                if isinstance(audio_rel, str) and (out_dir / audio_rel).is_file() and (out_dir / audio_rel).stat().st_size > 0:
                    print(
                        f"[{idx}/{total_n}] {entry.name}: cached ({existing.get('video_duration_sec')}s, "
                        f"{existing.get('frame_count')}f)"
                    )
                    continue
                if audio_rel is None and existing.get("orig_size") == entry.size and existing.get("note"):
                    print(f"[{idx}/{total_n}] {entry.name}: cached (no audio)")
                    continue

            pak_file = gow_iso_tool._pak_for_index(layout, entry.pak)
            base_rel = entry.sector * gow_iso_tool.SECTOR_SIZE

            def read_chunk(rel_off: int, length: int, _pf=pak_file, _base=base_rel) -> bytes:
                spans = _pf.map_span(_base + rel_off, length)
                if len(spans) == 1:
                    return gow_iso_tool.read_exact_at(fh, spans[0][0], spans[0][1])
                return b"".join(gow_iso_tool.read_exact_at(fh, off, ln) for off, ln in spans)

            stem = Path(entry.name).stem.upper()
            info = extract_pss_stream(
                read_chunk,
                entry.size,
                out_dir / stem,
                prefer_mp3=prefer_mp3,
                prefer_aac=prefer_aac,
            )
            info["pak"] = entry.pak
            info["sector"] = entry.sector
            info["name"] = key
            entries_meta[key] = info

            meta_out = {
                "iso_name": iso_path.name,
                "iso_size": iso_size,
                "count": len(entries_meta),
                "entries": entries_meta,
            }
            _atomic_write_json(meta_path, meta_out)

            size_kb = info["audio_mp3_bytes"] / 1024.0
            print(
                f"[{idx}/{total_n}] {key}: {info['video_duration_sec']}s ({info['frame_count']}f) -> "
                f"{size_kb:.0f} KB ({info['audio_file'] or info['note']})"
            )

    final_meta = {
        "iso_name": iso_path.name,
        "iso_size": iso_size,
        "count": len(entries_meta),
        "entries": entries_meta,
    }
    _atomic_write_json(meta_path, final_meta)
    return final_meta


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Extract speech-audit audio + metadata from GoW1 .PSS cutscenes")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--iso", help="Path to unmodified GoW1 ISO")
    group.add_argument("--test-pss", help="Path to a single .PSS file for testing")
    parser.add_argument("--out-dir", required=True, help="Output directory for compressed audio and metadata JSON")
    parser.add_argument("--include-bonus", action="store_true", help="Also process BONUS*.PSS extras")
    args = parser.parse_args(argv)

    out_dir = Path(args.out_dir)
    if args.test_pss:
        pss_path = Path(args.test_pss)
        out_dir.mkdir(parents=True, exist_ok=True)
        env_info = probe_ffmpeg_env()
        _atomic_write_json(out_dir / "termux_env.json", env_info)
        with pss_path.open("rb") as fh:
            total = pss_path.stat().st_size

            def read_chunk(off: int, length: int) -> bytes:
                fh.seek(off)
                return fh.read(length)

            info = extract_pss_stream(
                read_chunk,
                total,
                out_dir / pss_path.stem.upper(),
                prefer_mp3=bool(env_info.get("has_libmp3lame")),
                prefer_aac=bool(env_info.get("has_aac")),
            )
        _atomic_write_json(out_dir / "audit_meta.json", {"entries": {pss_path.name.upper(): info}})
        print(json.dumps(info, indent=2))
        return 0

    run_iso_audit(Path(args.iso), out_dir, include_bonus=args.include_bonus)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
