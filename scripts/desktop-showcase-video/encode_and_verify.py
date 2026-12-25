#!/usr/bin/env python3
"""Encode captured QEMU frames + real guest WAV into H.264 MP4, VP9 WebM, and PNG poster."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from media_utils import (  # noqa: E402
    MANIFEST_SCHEMA,
    analyze_wav,
    build_concat_script,
    check_safe_output_path,
    compute_frame_motion,
    sha256_file,
    validate_manifest,
)

DEFAULT_FFMPEG = "/nix/store/7bkyv5w5fwijn8mgsqdqpmcd88gvr520-ffmpeg-9.0.2-bin/bin/ffmpeg"
DEFAULT_FFPROBE = "/nix/store/7bkyv5w5fwijn8mgsqdqpmcd88gvr520-ffmpeg-9.0.2-bin/bin/ffprobe"


def find_bin(name: str, explicit: str | None, fallback: str) -> str:
    if explicit and Path(explicit).is_file():
        return explicit
    found = shutil.which(name)
    if found:
        return found
    if Path(fallback).is_file():
        return fallback
    raise FileNotFoundError(f"{name} binary not found")


def probe_media(ffprobe: str, media_path: Path) -> dict[str, Any]:
    res = subprocess.run(
        [
            ffprobe,
            "-v",
            "error",
            "-print_format",
            "json",
            "-show_format",
            "-show_streams",
            str(media_path),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(res.stdout)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture-dir", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--manifest-out", type=Path, required=True)
    parser.add_argument("--poster-out", type=Path, default=None)
    parser.add_argument("--ffmpeg", default=None)
    parser.add_argument("--ffprobe", default=None)
    parser.add_argument("--prefix", default="elysian-desktop-showcase")
    args = parser.parse_args()

    capture_dir = args.capture_dir.resolve()
    out_dir = args.out_dir.resolve()
    check_safe_output_path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    ffmpeg = find_bin("ffmpeg", args.ffmpeg, DEFAULT_FFMPEG)
    ffprobe = find_bin("ffprobe", args.ffprobe, DEFAULT_FFPROBE)

    timeline = json.loads((capture_dir / "timeline.json").read_text(encoding="utf-8"))
    frames = timeline["frames"]
    total_s = float(timeline["total_duration_s"])
    audio_wav = Path(timeline["audio_wav"])

    audio_stats = analyze_wav(audio_wav)
    motion_stats = compute_frame_motion([Path(f["path"]) for f in frames])

    concat_file = capture_dir / "concat.txt"
    concat_file.write_text(build_concat_script(frames, total_s), encoding="utf-8")

    mp4_path = out_dir / f"{args.prefix}.mp4"
    webm_path = out_dir / f"{args.prefix}.webm"
    poster_path = out_dir / f"{args.prefix}-poster.png"

    # Align captured guest WAV (emitted only while audio streams are active) to
    # the start of video_playback so Scenes 2 & 3 carry real synchronized audio.
    audio_offset_s = 0.0
    for scene in timeline.get("scenes", []):
        if scene.get("name") == "video_playback":
            audio_offset_s = max(0.0, float(scene.get("start_s", 0.0)))
            break

    delay_ms = int(round(audio_offset_s * 1000.0))
    video_filter = (
        "scale=1280:800:force_original_aspect_ratio=decrease,"
        "pad=1280:800:(ow-iw)/2:(oh-ih)/2,setsar=1"
    )
    # Use adelay (explicit silent PCM from t=0) instead of -itsoffset so every
    # browser and player sees a continuous zero-based audio timeline.
    audio_filter = f"adelay={delay_ms}:all=1,apad"
    target_dur = f"{total_s:.3f}"

    # Encode crisp compact H.264 MP4 muxed with real captured guest WAV audio.
    subprocess.run(
        [
            ffmpeg,
            "-y",
            "-loglevel",
            "error",
            "-f",
            "concat",
            "-safe",
            "0",
            "-i",
            str(concat_file),
            "-i",
            str(audio_wav),
            "-map",
            "0:v:0",
            "-map",
            "1:a:0",
            "-vf",
            video_filter,
            "-af",
            audio_filter,
            "-t",
            target_dur,
            "-c:v",
            "libx264",
            "-preset",
            "medium",
            "-crf",
            "26",
            "-pix_fmt",
            "yuv420p",
            "-r",
            "24",
            "-c:a",
            "aac",
            "-b:a",
            "128k",
            "-ac",
            "2",
            "-movflags",
            "+faststart",
            str(mp4_path),
        ],
        check=True,
    )

    # Encode compact VP9 WebM muxed with Opus audio.
    subprocess.run(
        [
            ffmpeg,
            "-y",
            "-loglevel",
            "error",
            "-f",
            "concat",
            "-safe",
            "0",
            "-i",
            str(concat_file),
            "-i",
            str(audio_wav),
            "-map",
            "0:v:0",
            "-map",
            "1:a:0",
            "-vf",
            video_filter,
            "-af",
            audio_filter,
            "-t",
            target_dur,
            "-c:v",
            "libvpx-vp9",
            "-crf",
            "34",
            "-b:v",
            "0",
            "-row-mt",
            "1",
            "-pix_fmt",
            "yuv420p",
            "-r",
            "24",
            "-c:a",
            "libopus",
            "-b:a",
            "96k",
            "-ac",
            "2",
            str(webm_path),
        ],
        check=True,
    )

    # Prefer scene4-ide or scene1-desktop screenshot for a sharp poster.
    chosen_poster_src = None
    for candidate in ("scene4-ide.png", "scene2-video.png", "scene1-desktop.png"):
        p = capture_dir / candidate
        if p.is_file():
            chosen_poster_src = p
            break
    if chosen_poster_src is not None:
        shutil.copyfile(chosen_poster_src, poster_path)
    else:
        mid = frames[len(frames) // 2]["path"]
        subprocess.run([ffmpeg, "-y", "-loglevel", "error", "-i", mid, str(poster_path)], check=True)

    if args.poster_out is not None:
        args.poster_out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(poster_path, args.poster_out)

    mp4_probe = probe_media(ffprobe, mp4_path)
    webm_probe = probe_media(ffprobe, webm_path)

    def asset_meta(p: Path, probe: dict[str, Any] | None = None) -> dict[str, Any]:
        meta: dict[str, Any] = {
            "filename": p.name,
            "bytes": p.stat().st_size,
            "sha256": sha256_file(p),
        }
        if probe is not None:
            streams = [
                {
                    "codec_type": s.get("codec_type"),
                    "codec_name": s.get("codec_name"),
                    "width": s.get("width"),
                    "height": s.get("height"),
                    "sample_rate": s.get("sample_rate"),
                    "channels": s.get("channels"),
                }
                for s in probe.get("streams", [])
            ]
            meta["duration_s"] = round(float(probe.get("format", {}).get("duration", 0.0)), 3)
            meta["streams"] = streams
        return meta

    manifest = {
        "schema": MANIFEST_SCHEMA,
        "title": "Elysian Realm End-to-End Boot-to-Desktop Showcase",
        "capture_method": "qemu-kvm-qmp-screendump-and-ich9-hda-wav",
        "audio_offset_s": round(audio_offset_s, 3),
        "scenes": timeline["scenes"],
        "notes": timeline.get("notes", {}),
        "video": motion_stats,
        "audio": audio_stats,
        "assets": {
            "mp4": asset_meta(mp4_path, mp4_probe),
            "webm": asset_meta(webm_path, webm_probe),
            "poster": asset_meta(poster_path),
        },
    }

    errors = validate_manifest(manifest)
    args.manifest_out.parent.mkdir(parents=True, exist_ok=True)
    args.manifest_out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2), flush=True)
    if errors:
        print(f"MANIFEST VALIDATION WARNINGS/ERRORS: {errors}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
