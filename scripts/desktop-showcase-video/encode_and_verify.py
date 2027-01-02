#!/usr/bin/env python3
"""Encode captured QEMU frames + real guest WAV into H.264 MP4, VP9 WebM, < 8 MiB animated WebP, and PNG poster."""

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
    MANIFEST_SCHEMA_V2,
    MAX_WEBP_BYTES,
    WEBP_PRESETS,
    build_concat_script,
    build_readiness_gap_report,
    build_webp_ffmpeg_argv,
    check_safe_output_path,
    check_webp_size_budget,
    compute_frame_motion,
    select_webp_preset,
    sha256_file,
    validate_manifest,
    validate_manifest_v2,
    analyze_wav,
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


def encode_animated_webp(
    ffmpeg: str,
    concat_file: Path,
    webp_path: Path,
    target_dur: str,
    *,
    max_bytes: int = MAX_WEBP_BYTES,
    runner: Any = subprocess.run,
) -> dict[str, Any]:
    """Encode a 24-bit animated WebP via libwebp, stepping down presets until < max_bytes."""
    last_budget: dict[str, Any] = {}
    for attempt in range(len(WEBP_PRESETS)):
        preset = select_webp_preset(attempt)
        argv = build_webp_ffmpeg_argv(
            ffmpeg,
            concat_file,
            webp_path,
            width=preset["width"],
            height=preset["height"],
            fps=preset["fps"],
            quality=preset["quality"],
            compression_level=preset["compression_level"],
            loop=0,
            target_dur=target_dur,
        )
        runner(argv, check=True)
        budget = check_webp_size_budget(webp_path, max_bytes=max_bytes)
        last_budget = budget
        if budget["within_budget"]:
            return {
                "filename": webp_path.name,
                "bytes": budget["bytes"],
                "max_bytes": max_bytes,
                "within_budget": True,
                "is_webp": budget["is_webp"],
                "sha256": sha256_file(webp_path),
                "preset_attempt": attempt,
                **preset,
            }
    raise RuntimeError(
        f"animated WebP could not fit under {max_bytes} bytes after {len(WEBP_PRESETS)} presets "
        f"(last={last_budget.get('bytes', 0)} bytes, is_webp={last_budget.get('is_webp', False)})"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture-dir", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--manifest-out", type=Path, required=True)
    parser.add_argument("--poster-out", type=Path, default=None)
    parser.add_argument("--readiness-in", type=Path, default=None)
    parser.add_argument("--readiness-out", type=Path, default=None)
    parser.add_argument("--ffmpeg", default=None)
    parser.add_argument("--ffprobe", default=None)
    parser.add_argument("--prefix", default="elysian-desktop-showcase")
    parser.add_argument("--max-webp-bytes", type=int, default=MAX_WEBP_BYTES)
    parser.add_argument("--skip-webp", action="store_true")
    parser.add_argument("--schema-version", choices=("auto", "v1", "v2"), default="auto")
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
    webp_path = out_dir / f"{args.prefix}.webp"
    poster_path = out_dir / f"{args.prefix}-poster.png"

    # Align captured guest WAV (emitted only while audio streams are active) to
    # the start of video_playback / firefox_youtube_playback so playback scenes carry real audio.
    audio_offset_s = 0.0
    for scene in timeline.get("scenes", []):
        if scene.get("name") in ("video_playback", "firefox_youtube_playback"):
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

    # Prefer crisp desktop/YouTube screenshot for the poster.
    chosen_poster_src = None
    for candidate in (
        "scene5-youtube.png",
        "scene4-kwin-portals.png",
        "scene4-ide.png",
        "scene3-greeter.png",
        "scene2-video.png",
        "scene1-desktop.png",
    ):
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

    webp_meta: dict[str, Any] | None = None
    if not args.skip_webp:
        webp_meta = encode_animated_webp(
            ffmpeg,
            concat_file,
            webp_path,
            target_dur,
            max_bytes=args.max_webp_bytes,
        )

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

    readiness_gaps: dict[str, Any]
    if args.readiness_in is not None and args.readiness_in.is_file():
        readiness_gaps = json.loads(args.readiness_in.read_text(encoding="utf-8"))
    elif (capture_dir / "readiness_gaps.json").is_file():
        readiness_gaps = json.loads((capture_dir / "readiness_gaps.json").read_text(encoding="utf-8"))
    else:
        readiness_gaps = build_readiness_gap_report()

    if args.readiness_out is not None:
        args.readiness_out.parent.mkdir(parents=True, exist_ok=True)
        args.readiness_out.write_text(json.dumps(readiness_gaps, indent=2) + "\n", encoding="utf-8")

    use_v2 = (
        args.schema_version == "v2"
        or (args.schema_version == "auto" and webp_meta is not None and len(timeline.get("scenes", [])) >= 5)
    )
    assets: dict[str, Any] = {
        "mp4": asset_meta(mp4_path, mp4_probe),
        "webm": asset_meta(webm_path, webm_probe),
        "poster": asset_meta(poster_path),
    }
    if webp_meta is not None:
        assets["webp"] = webp_meta

    manifest: dict[str, Any] = {
        "schema": MANIFEST_SCHEMA_V2 if use_v2 else MANIFEST_SCHEMA,
        "title": (
            "Elysian Realm 5-Scene Boot-to-YouTube Showcase"
            if use_v2
            else "Elysian Realm End-to-End Boot-to-Desktop Showcase"
        ),
        "capture_method": "qemu-kvm-qmp-screendump-and-ich9-hda-wav",
        "audio_offset_s": round(audio_offset_s, 3),
        "scenes": timeline["scenes"],
        "notes": timeline.get("notes", {}),
        "video": motion_stats,
        "audio": audio_stats,
        "assets": assets,
    }
    if use_v2:
        manifest["readiness_gaps"] = readiness_gaps

    errors = (
        validate_manifest_v2(manifest, max_webp_bytes=args.max_webp_bytes)
        if use_v2
        else validate_manifest(manifest)
    )
    args.manifest_out.parent.mkdir(parents=True, exist_ok=True)
    args.manifest_out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2), flush=True)
    if errors:
        print(f"MANIFEST VALIDATION WARNINGS/ERRORS: {errors}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
