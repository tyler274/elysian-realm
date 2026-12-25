#!/usr/bin/env python3
"""Pure-stdlib media, timeline, waveform, and safety helpers for desktop showcase capture."""

from __future__ import annotations

import hashlib
import math
from pathlib import Path
import struct
from typing import Any, Sequence
import wave

FORBIDDEN_PATH_PREFIXES: tuple[str, ...] = (
    "/dev/sd",
    "/dev/nvme",
    "/dev/vd",
    "/boot",
    "/var/lib/sbctl",
    "/etc/nixos",
)

MANIFEST_SCHEMA = "elysian-desktop-showcase/v1"


def check_safe_output_path(path: Path) -> None:
    """Reject paths targeting real host disks, ESPs, or system secrets."""
    raw = str(path.resolve())
    for prefix in FORBIDDEN_PATH_PREFIXES:
        if raw == prefix or raw.startswith(prefix + "/") or raw.startswith(prefix):
            if prefix.startswith("/dev/") or raw == prefix or raw.startswith(prefix + "/"):
                raise ValueError(f"Refusing unsafe output path: {raw}")


def sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of a file."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def analyze_wav(wav_path: Path, window_ms: int = 250, silence_rms: float = 50.0) -> dict[str, Any]:
    """Analyze a 16-bit PCM WAV file for real non-silent audio content."""
    with wave.open(str(wav_path), "rb") as wf:
        channels = wf.getnchannels()
        sample_width = wf.getsampwidth()
        sample_rate = wf.getframerate()
        n_frames = wf.getnframes()
        if sample_width != 2:
            raise ValueError(f"Expected 16-bit PCM WAV, got {sample_width * 8}-bit")
        raw = wf.readframes(n_frames)

    total_samples = len(raw) // 2
    if total_samples == 0 or channels == 0 or sample_rate == 0:
        return {
            "channels": channels,
            "sample_rate_hz": sample_rate,
            "duration_s": 0.0,
            "peak_abs": 0,
            "rms": 0.0,
            "rms_dbfs": -120.0,
            "active_windows": 0,
            "total_windows": 0,
            "first_active_s": None,
            "last_active_s": None,
            "non_silent": False,
        }

    samples = struct.unpack(f"<{total_samples}h", raw)
    peak_abs = max(abs(s) for s in samples)
    sum_sq = sum(s * s for s in samples)
    rms = math.sqrt(sum_sq / total_samples)
    rms_dbfs = 20.0 * math.log10(rms / 32768.0) if rms > 0 else -120.0

    win_samples = max(1, int(sample_rate * channels * (window_ms / 1000.0)))
    active_windows = 0
    total_windows = 0
    first_active_s: float | None = None
    last_active_s: float | None = None
    for idx in range(0, total_samples, win_samples):
        chunk = samples[idx : idx + win_samples]
        if not chunk:
            continue
        total_windows += 1
        w_rms = math.sqrt(sum(s * s for s in chunk) / len(chunk))
        if w_rms >= silence_rms:
            t_s = idx / float(sample_rate * channels)
            active_windows += 1
            if first_active_s is None:
                first_active_s = round(t_s, 3)
            last_active_s = round((idx + len(chunk)) / float(sample_rate * channels), 3)

    return {
        "channels": channels,
        "sample_rate_hz": sample_rate,
        "duration_s": round(n_frames / float(sample_rate), 3),
        "peak_abs": int(peak_abs),
        "rms": round(rms, 2),
        "rms_dbfs": round(rms_dbfs, 2),
        "active_windows": active_windows,
        "total_windows": total_windows,
        "first_active_s": first_active_s,
        "last_active_s": last_active_s,
        "non_silent": active_windows > 0 and peak_abs > int(silence_rms),
    }


def compute_frame_motion(frame_paths: Sequence[Path]) -> dict[str, Any]:
    """Count distinct frame hashes and consecutive frame transitions."""
    if not frame_paths:
        return {"frame_count": 0, "unique_frames": 0, "transitions": 0, "has_motion": False}
    hashes = [sha256_file(p) for p in frame_paths]
    unique = len(set(hashes))
    transitions = sum(1 for a, b in zip(hashes, hashes[1:]) if a != b)
    return {
        "frame_count": len(hashes),
        "unique_frames": unique,
        "transitions": transitions,
        "has_motion": unique >= 2 and transitions >= 1,
    }


def build_concat_script(frames: Sequence[dict[str, Any]], end_time_s: float) -> str:
    """Build an ffmpeg concat demuxer script preserving real capture timestamps."""
    if not frames:
        raise ValueError("Cannot build concat script with zero frames")
    lines = ["ffconcat version 1.0"]
    ordered = sorted(frames, key=lambda r: float(r["t_s"]))
    for idx, rec in enumerate(ordered):
        t_cur = float(rec["t_s"])
        if idx + 1 < len(ordered):
            dur = max(0.05, float(ordered[idx + 1]["t_s"]) - t_cur)
        else:
            dur = max(0.25, end_time_s - t_cur)
        escaped = str(rec["path"]).replace("'", "'\\''")
        lines.append(f"file '{escaped}'")
        lines.append(f"duration {dur:.4f}")
    # Repeat final frame per ffmpeg concat demuxer specification.
    last_escaped = str(ordered[-1]["path"]).replace("'", "'\\''")
    lines.append(f"file '{last_escaped}'")
    return "\n".join(lines) + "\n"


def validate_manifest(manifest: dict[str, Any]) -> list[str]:
    """Validate required fields and non-empty proofs in a showcase manifest."""
    errors: list[str] = []
    if manifest.get("schema") != MANIFEST_SCHEMA:
        errors.append(f"unexpected schema: {manifest.get('schema')!r}")
    if not manifest.get("scenes"):
        errors.append("manifest must list scenes")
    audio = manifest.get("audio", {})
    if not audio.get("non_silent"):
        errors.append("captured guest audio must be verified non-silent")
    video = manifest.get("video", {})
    if not video.get("has_motion"):
        errors.append("captured video must demonstrate inter-frame motion")
    assets = manifest.get("assets", {})
    for key in ("mp4", "webm", "poster"):
        entry = assets.get(key)
        if not isinstance(entry, dict) or not entry.get("sha256"):
            errors.append(f"missing asset metadata for {key}")
    return errors
