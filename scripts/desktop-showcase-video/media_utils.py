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
MANIFEST_SCHEMA_V2 = "elysian-desktop-showcase/v2"
READINESS_SCHEMA = "elysian-showcase-readiness/v1"
YOUTUBE_SHOWCASE_URL = "https://www.youtube.com/watch?v=RUe2BDz6RO4"
MAX_WEBP_BYTES = 8 * 1024 * 1024

SHOWCASE_SCENES_V2: tuple[tuple[str, str], ...] = (
    ("philia_boot_menu", "PhiLia093 UEFI Secure Boot Menu (artwork + TPM2)"),
    ("zfs_elysia_boot", "OpenZFS Elysia Kernel Boot & Services"),
    ("elysian_greeter_vulkan", "elysian-greeter Vulkan Login & Auth"),
    ("kwin_pipewire_portals", "elysian-kwin Wayland + PipeWire + XDG Desktop Portals"),
    ("firefox_youtube_playback", f"Firefox Playing YouTube ({YOUTUBE_SHOWCASE_URL})"),
)

WEBP_PRESETS: tuple[dict[str, int], ...] = (
    {"width": 960, "height": 600, "fps": 10, "quality": 68, "compression_level": 6},
    {"width": 800, "height": 500, "fps": 8, "quality": 58, "compression_level": 6},
    {"width": 720, "height": 450, "fps": 6, "quality": 48, "compression_level": 6},
    {"width": 640, "height": 400, "fps": 5, "quality": 40, "compression_level": 6},
    {"width": 512, "height": 320, "fps": 4, "quality": 32, "compression_level": 6},
)

READINESS_CHECK_IDS: tuple[str, ...] = (
    "philia_artwork",
    "zfs_elysia_kernel",
    "elysian_greeter_vulkan",
    "elysian_kwin_wayland",
    "pipewire_audio",
    "xdg_portals",
    "firefox_youtube",
    "libwebp_encoder",
    "ffmpeg_ffprobe",
    "kvm_device",
)

READINESS_STATUSES: tuple[str, ...] = ("Ready", "Missing", "PendingLive")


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


def validate_showcase_url(url: str) -> str:
    """Validate that a showcase playback URL is a safe HTTPS URL without shell chars."""
    if not isinstance(url, str) or not url.startswith("https://"):
        raise ValueError(f"showcase URL must use https://: {url!r}")
    if len(url) > 512:
        raise ValueError("showcase URL exceeds 512 bytes")
    for ch in url:
        if ord(ch) <= 0x20 or ord(ch) == 0x7F or ch in "'\"`$;|<>\\(){}":
            raise ValueError(f"showcase URL contains disallowed character: {ch!r}")
    authority = url[len("https://") :].split("/", 1)[0]
    if not authority or "@" in authority:
        raise ValueError(f"showcase URL must not be empty or carry credentials: {url!r}")
    return url


def select_webp_preset(attempt_index: int) -> dict[str, int]:
    """Return progressive libwebp encoding parameters for size-budget fitting."""
    if not isinstance(attempt_index, int) or isinstance(attempt_index, bool) or attempt_index < 0:
        raise ValueError("attempt_index must be a non-negative integer")
    if attempt_index >= len(WEBP_PRESETS):
        raise IndexError(f"no WebP preset for attempt {attempt_index}")
    return dict(WEBP_PRESETS[attempt_index])


def build_webp_ffmpeg_argv(
    ffmpeg: str,
    concat_file: Path,
    out_path: Path,
    *,
    width: int = 960,
    height: int = 600,
    fps: int = 10,
    quality: int = 68,
    compression_level: int = 6,
    loop: int = 0,
    target_dur: str | None = None,
) -> list[str]:
    """Build argv-only ffmpeg command producing a 24-bit animated WebP via libwebp."""
    if width < 64 or height < 64 or fps < 1 or fps > 30:
        raise ValueError("WebP dimensions/fps out of supported bounds")
    if not (0 <= quality <= 100) or not (0 <= compression_level <= 6):
        raise ValueError("WebP quality must be 0..=100 and compression_level 0..=6")
    vf = (
        f"fps={fps},"
        f"scale={width}:{height}:force_original_aspect_ratio=decrease,"
        f"pad={width}:{height}:(ow-iw)/2:(oh-ih)/2,setsar=1"
    )
    argv = [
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
    ]
    if target_dur is not None:
        argv.extend(["-t", target_dur])
    argv.extend(
        [
            "-vf",
            vf,
            "-c:v",
            "libwebp",
            "-lossless",
            "0",
            "-compression_level",
            str(compression_level),
            "-q:v",
            str(quality),
            "-preset",
            "default",
            "-pix_fmt",
            "yuv420p",
            "-loop",
            str(loop),
            "-an",
            "-vsync",
            "0",
            str(out_path),
        ]
    )
    return argv


def check_webp_size_budget(webp_path: Path, max_bytes: int = MAX_WEBP_BYTES) -> dict[str, Any]:
    """Verify RIFF/WEBP magic and strict byte budget (< max_bytes)."""
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")
    if not webp_path.is_file():
        return {
            "path": str(webp_path),
            "bytes": 0,
            "max_bytes": max_bytes,
            "is_webp": False,
            "within_budget": False,
        }
    size = webp_path.stat().st_size
    with webp_path.open("rb") as fh:
        hdr = fh.read(12)
    is_webp = len(hdr) == 12 and hdr[:4] == b"RIFF" and hdr[8:12] == b"WEBP"
    return {
        "path": str(webp_path),
        "bytes": size,
        "max_bytes": max_bytes,
        "is_webp": is_webp,
        "within_budget": is_webp and 0 < size < max_bytes,
    }


def build_readiness_gap_report(
    observed: dict[str, dict[str, Any]] | None = None,
    *,
    target_url: str = YOUTUBE_SHOWCASE_URL,
) -> dict[str, Any]:
    """Build a structured honest readiness-gap JSON report for the 5-scene showcase."""
    validate_showcase_url(target_url)
    raw = observed or {}
    checks: list[dict[str, Any]] = []
    for cid in READINESS_CHECK_IDS:
        entry = raw.get(cid)
        if not isinstance(entry, dict):
            checks.append(
                {
                    "id": cid,
                    "status": "PendingLive",
                    "detail": "not probed in current environment",
                }
            )
            continue
        status = str(entry.get("status", "PendingLive"))
        if status not in READINESS_STATUSES:
            raise ValueError(f"invalid readiness status for {cid}: {status!r}")
        checks.append(
            {
                "id": cid,
                "status": status,
                "detail": str(entry.get("detail", "")),
            }
        )

    ready_n = sum(1 for c in checks if c["status"] == "Ready")
    missing_n = sum(1 for c in checks if c["status"] == "Missing")
    pending_n = sum(1 for c in checks if c["status"] == "PendingLive")
    if missing_n == 0 and pending_n == 0:
        overall = "Ready"
    elif missing_n > 0:
        overall = "Blocked"
    else:
        overall = "Partial"

    return {
        "schema": READINESS_SCHEMA,
        "ticket": "DAB-3764",
        "target_url": target_url,
        "overall_status": overall,
        "summary": {
            "total": len(checks),
            "ready": ready_n,
            "missing": missing_n,
            "pending_live": pending_n,
        },
        "checks": checks,
    }


def validate_manifest_v2(
    manifest: dict[str, Any],
    *,
    max_webp_bytes: int = MAX_WEBP_BYTES,
) -> list[str]:
    """Validate a 5-scene Boot-to-YouTube manifest including < 8 MiB animated WebP."""
    errors: list[str] = []
    if manifest.get("schema") != MANIFEST_SCHEMA_V2:
        errors.append(f"unexpected schema: {manifest.get('schema')!r} (expected {MANIFEST_SCHEMA_V2!r})")
    scenes = manifest.get("scenes")
    if not isinstance(scenes, list):
        errors.append("manifest must list scenes")
    else:
        present = {s.get("name") for s in scenes if isinstance(s, dict)}
        for name, _ in SHOWCASE_SCENES_V2:
            if name not in present:
                errors.append(f"missing required 5-scene entry: {name}")
    audio = manifest.get("audio", {})
    if not audio.get("non_silent"):
        errors.append("captured guest audio must be verified non-silent")
    video = manifest.get("video", {})
    if not video.get("has_motion"):
        errors.append("captured video must demonstrate inter-frame motion")
    assets = manifest.get("assets", {})
    for key in ("mp4", "webm", "webp", "poster"):
        entry = assets.get(key)
        if not isinstance(entry, dict) or not entry.get("sha256"):
            errors.append(f"missing asset metadata for {key}")
    webp = assets.get("webp")
    if isinstance(webp, dict):
        wbytes = webp.get("bytes", 0)
        if not isinstance(wbytes, int) or isinstance(wbytes, bool) or not (0 < wbytes < max_webp_bytes):
            errors.append(f"webp asset bytes ({wbytes}) must be in 1..{max_webp_bytes - 1}")
        if webp.get("within_budget") is not True:
            errors.append("webp asset must set within_budget=true")
    gaps = manifest.get("readiness_gaps")
    if not isinstance(gaps, dict) or gaps.get("schema") != READINESS_SCHEMA:
        errors.append("manifest missing valid readiness_gaps report")
    return errors
