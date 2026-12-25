#!/usr/bin/env python3
"""Validate and normalize all GoW1 .srt subtitle files against video durations."""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import dataclass
from pathlib import Path

TIME_RE = re.compile(r"^(\d{2}):(\d{2}):(\d{2})[,.](\d{3})\s+-->\s+(\d{2}):(\d{2}):(\d{2})[,.](\d{3})$")
OLYMPOS_RE = re.compile(r"\bOlympos", re.IGNORECASE)
FORBIDDEN_PATTERNS = (
    ("OCR 'ii '", re.compile(r"(?:^|\n)ii\s")),
    ("OCR 'Pa Çök'", re.compile(r"Pa\s+Çök", re.IGNORECASE)),
    ("replacement char", re.compile(r"\ufffd")),
)


@dataclass
class Cue:
    start_ms: int
    end_ms: int
    text: str


def parse_ms(h: str, m: str, s: str, ms: str) -> int:
    return ((int(h) * 60 + int(m)) * 60 + int(s)) * 1000 + int(ms)


def format_ms(ms: int) -> str:
    if ms < 0:
        raise ValueError(f"Negative timestamp: {ms}")
    total_s, rem_ms = divmod(ms, 1000)
    total_m, sec = divmod(total_s, 60)
    hour, minute = divmod(total_m, 60)
    return f"{hour:02d}:{minute:02d}:{sec:02d},{rem_ms:03d}"


def parse_srt(raw_text: str, filename: str) -> list[Cue]:
    clean = raw_text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n").strip()
    if not clean:
        raise ValueError(f"{filename}: empty SRT file")
    blocks = re.split(r"\n{2,}", clean)
    cues: list[Cue] = []
    for block_idx, block in enumerate(blocks, start=1):
        lines = block.splitlines()
        if len(lines) < 3:
            raise ValueError(f"{filename}: malformed block #{block_idx}: {block!r}")
        match = TIME_RE.match(lines[1].strip())
        if not match:
            raise ValueError(f"{filename}: bad timestamp in block #{block_idx}: {lines[1]!r}")
        start_ms = parse_ms(*match.group(1, 2, 3, 4))
        end_ms = parse_ms(*match.group(5, 6, 7, 8))
        if end_ms <= start_ms:
            raise ValueError(f"{filename}: non-positive cue duration in block #{block_idx}")
        text = "\n".join(line.rstrip() for line in lines[2:]).strip()
        if not text:
            raise ValueError(f"{filename}: empty subtitle text in block #{block_idx}")
        cues.append(Cue(start_ms=start_ms, end_ms=end_ms, text=text))
    return cues


def render_srt(cues: list[Cue]) -> str:
    parts = [f"{idx}\n{format_ms(cue.start_ms)} --> {format_ms(cue.end_ms)}\n{cue.text}" for idx, cue in enumerate(cues, start=1)]
    return "\n\n".join(parts) + "\n"


def sanitize_directory(srt_dir: Path, meta_path: Path, expected_count: int = 37) -> dict[str, int]:
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    entries: dict[str, dict[str, object]] = meta["entries"]
    srt_files = sorted(srt_dir.glob("*.srt"))
    if expected_count and len(srt_files) != expected_count:
        raise AssertionError(f"Expected {expected_count} .srt files in {srt_dir}, found {len(srt_files)}")

    stats = {"files": 0, "cues": 0, "olympos_fixes": 0, "overlap_clamps": 0, "end_clamps": 0, "rewritten": 0}
    for srt_path in srt_files:
        pss_name = f"{srt_path.stem.upper()}.PSS"
        if pss_name not in entries:
            raise KeyError(f"{srt_path.name}: {pss_name} missing from {meta_path}")
        dur_sec = float(entries[pss_name]["video_duration_sec"])
        max_end_ms = int((dur_sec - 0.10) * 1000)

        orig_bytes = srt_path.read_bytes()
        cues = parse_srt(orig_bytes.decode("utf-8"), srt_path.name)
        cues.sort(key=lambda c: (c.start_ms, c.end_ms))

        for cue in cues:
            for label, pat in FORBIDDEN_PATTERNS:
                if pat.search(cue.text):
                    raise AssertionError(f"{srt_path.name}: forbidden {label} in {cue.text!r}")
            new_text, count = OLYMPOS_RE.subn("Olimpos", cue.text)
            if count:
                stats["olympos_fixes"] += count
                cue.text = new_text
            if cue.end_ms > max_end_ms:
                cue.end_ms = max_end_ms
                stats["end_clamps"] += 1
            if cue.end_ms <= cue.start_ms:
                raise AssertionError(
                    f"{srt_path.name}: cue ends before start after clamp ({cue.start_ms} >= {cue.end_ms}, max_end={max_end_ms})"
                )

        for idx in range(len(cues) - 1):
            cur = cues[idx]
            nxt = cues[idx + 1]
            if cur.end_ms > nxt.start_ms - 20:
                cur.end_ms = nxt.start_ms - 20
                stats["overlap_clamps"] += 1
                if cur.end_ms <= cur.start_ms:
                    raise AssertionError(
                        f"{srt_path.name}: cue #{idx + 1} collapsed after overlap clamp ({cur.start_ms} >= {cur.end_ms})"
                    )

        rendered = render_srt(cues).encode("utf-8")
        if rendered != orig_bytes:
            srt_path.write_bytes(rendered)
            stats["rewritten"] += 1
        stats["files"] += 1
        stats["cues"] += len(cues)

    return stats


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate and normalize all GoW1 SRT files")
    repo_root = Path(__file__).resolve().parent.parent
    parser.add_argument("--srt-dir", default=str(repo_root / "subtitles" / "srt" / "GoW1"))
    parser.add_argument("--meta", default=str(repo_root / "work" / "audio_audit" / "audit_meta.json"))
    parser.add_argument("--expected-count", type=int, default=37)
    args = parser.parse_args(argv)

    stats = sanitize_directory(Path(args.srt_dir), Path(args.meta), expected_count=args.expected_count)
    print(json.dumps(stats, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
