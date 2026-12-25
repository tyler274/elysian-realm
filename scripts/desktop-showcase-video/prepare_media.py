#!/usr/bin/env python3
"""Prepare royalty-free showcase video, music, sample Rust crate, and squashfs bundle."""

from __future__ import annotations

import argparse
import math
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import wave

DEFAULT_FFMPEG = "/nix/store/7bkyv5w5fwijn8mgsqdqpmcd88gvr520-ffmpeg-9.0.2-bin/bin/ffmpeg"

HELLO_CARGO_TOML = """\
[package]
name = "hello-elysia"
version = "0.1.0"
edition = "2024"
"""

HELLO_LIB_RS = """\
//! Live IDE demonstration crate compiled inside the Elysian Realm desktop VM.

/// Returns the greeting verified during the live edit -> compile -> test loop.
pub fn greet(target: &str) -> String {
    format!("Hello from {target}!")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn greets_elysia() {
        assert_eq!(greet("Elysia"), "Hello from Elysia!");
    }
}
"""

HELLO_MAIN_RS = """\
fn main() {
    println!("{}", hello_elysia::greet("Elysian Realm"));
}
"""


def find_ffmpeg(explicit: str | None) -> str:
    if explicit and Path(explicit).is_file():
        return explicit
    found = shutil.which("ffmpeg")
    if found:
        return found
    if Path(DEFAULT_FFMPEG).is_file():
        return DEFAULT_FFMPEG
    raise FileNotFoundError("ffmpeg binary not found; pass --ffmpeg")


def generate_media(out_dir: Path, ffmpeg: str) -> tuple[Path, Path, Path]:
    media_dir = out_dir / "media"
    crate_dir = media_dir / "hello-elysia" / "src"
    crate_dir.mkdir(parents=True, exist_ok=True)

    video_path = media_dir / "showcase_video.mp4"
    music_path = media_dir / "showcase_music.wav"

    # Royalty-free moving test video with C-major triad harmonic audio.
    subprocess.run(
        [
            ffmpeg,
            "-y",
            "-loglevel",
            "error",
            "-f",
            "lavfi",
            "-i",
            "testsrc2=size=1280x720:rate=30:duration=10",
            "-f",
            "lavfi",
            "-i",
            "aevalsrc=0.20*sin(2*PI*261.63*t)+0.16*sin(2*PI*329.63*t)+0.14*sin(2*PI*392.00*t):s=48000:d=10",
            "-c:v",
            "libx264",
            "-pix_fmt",
            "yuv420p",
            "-preset",
            "veryfast",
            "-crf",
            "23",
            "-c:a",
            "aac",
            "-b:a",
            "128k",
            "-ac",
            "2",
            "-shortest",
            str(video_path),
        ],
        check=True,
    )

    # Royalty-free 12-second melodic chord progression (Cmaj7 -> Am7 -> Fmaj7 -> G7)
    # synthesized in pure Python with smooth per-note envelopes (stereo 48 kHz PCM).
    sample_rate = 48000
    chords = [
        (261.63, 329.63, 392.00, 493.88),  # Cmaj7
        (220.00, 261.63, 329.63, 392.00),  # Am7
        (174.61, 220.00, 261.63, 329.63),  # Fmaj7
        (196.00, 246.94, 293.66, 349.23),  # G7
    ]
    total_frames = sample_rate * 12
    buf = bytearray(total_frames * 4)
    for i in range(total_frames):
        t = i / sample_rate
        chord_idx = int(t // 3.0) % len(chords)
        local_t = t - (chord_idx * 3.0)
        chord = chords[chord_idx]
        # Gentle attack/release envelope + subtle shimmer between L and R channels.
        env = min(1.0, local_t / 0.12) * min(1.0, max(0.0, (3.0 - local_t) / 0.25))
        if t > 11.4:
            env *= max(0.0, (12.0 - t) / 0.6)
        arp_idx = int(local_t * 2.0) % len(chord)
        left = 0.0
        right = 0.0
        for j, freq in enumerate(chord):
            amp = 0.18 if j == arp_idx else 0.10
            left += amp * math.sin(2.0 * math.pi * freq * t)
            right += amp * math.sin(2.0 * math.pi * (freq * 1.0015) * t)
        s_l = max(-32767, min(32767, int(env * left * 26000.0)))
        s_r = max(-32767, min(32767, int(env * right * 26000.0)))
        struct.pack_into("<hh", buf, i * 4, s_l, s_r)
    with wave.open(str(music_path), "wb") as wf:
        wf.setnchannels(2)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(buf)

    (media_dir / "hello-elysia" / "Cargo.toml").write_text(HELLO_CARGO_TOML, encoding="utf-8")
    (crate_dir / "lib.rs").write_text(HELLO_LIB_RS, encoding="utf-8")
    (crate_dir / "main.rs").write_text(HELLO_MAIN_RS, encoding="utf-8")

    return video_path, music_path, media_dir / "hello-elysia"


def stage_store_delta(stage_dir: Path, delta_list_files: list[Path]) -> int:
    store_dir = stage_dir / "delta" / "store"
    store_dir.mkdir(parents=True, exist_ok=True)
    seen: set[str] = set()
    for list_file in delta_list_files:
        for line in list_file.read_text(encoding="utf-8").splitlines():
            p = line.strip()
            if not p or not p.startswith("/nix/store/") or p in seen:
                continue
            src = Path(p)
            if not src.exists():
                continue
            seen.add(p)
            dst = store_dir / src.name
            if not dst.exists():
                subprocess.run(["cp", "-a", str(src), str(dst)], check=True)
    return len(seen)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--ffmpeg", default=None)
    parser.add_argument("--delta-list", type=Path, action="append", default=[])
    parser.add_argument("--skip-squashfs", action="store_true")
    args = parser.parse_args()

    out_dir = args.out_dir.resolve()
    stage = out_dir / "bundle-stage"
    if stage.exists():
        shutil.rmtree(stage)
    stage.mkdir(parents=True, exist_ok=True)

    ffmpeg = find_ffmpeg(args.ffmpeg)
    video_path, music_path, crate_path = generate_media(stage, ffmpeg)
    print(f"generated video={video_path} music={music_path} crate={crate_path}", flush=True)

    if args.delta_list:
        count = stage_store_delta(stage, args.delta_list)
        print(f"staged {count} store delta paths", flush=True)

    if not args.skip_squashfs:
        mksq = shutil.which("mksquashfs")
        if not mksq:
            raise FileNotFoundError("mksquashfs not found on PATH")
        sq_path = out_dir / "showcase_bundle.squashfs"
        if sq_path.exists():
            sq_path.unlink()
        subprocess.run(
            [mksq, str(stage), str(sq_path), "-noappend", "-comp", "zstd", "-Xcompression-level", "1", "-all-root"],
            check=True,
        )
        print(f"built {sq_path} ({sq_path.stat().st_size} bytes)", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
