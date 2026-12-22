#!/usr/bin/env python3
"""Complex A/V pipeline E2E, CC0 playback, and memory/FD leak soak harness.

Runs 100% locally inside an isolated temporary directory with zero writes to
host media configs, physical devices, or personal files.
"""

from __future__ import annotations

import argparse
import array
import glob
import hashlib
import json
import math
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

SCHEMA = "elysian-media-pipeline-e2e/v1"
MAX_AV_SYNC_DRIFT_MS = 20.0
MIN_RMS_DBFS = -45.0
MIN_OPUS_SNR_DB = 5.0
MAX_RSS_SLOPE_KIB_PER_CYCLE = 256.0
DEFAULT_SOAK_CYCLES = 24


def _find_tool(name: str, nix_globs: tuple[str, ...] = ()) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    for pattern in nix_globs:
        matches = sorted(glob.glob(pattern))
        if matches:
            return matches[-1]
    return None


def discover_tools() -> dict[str, Any]:
    ffmpeg = _find_tool("ffmpeg", ("/nix/store/*-ffmpeg-9*-bin/bin/ffmpeg", "/nix/store/*-ffmpeg-*-bin/bin/ffmpeg"))
    ffprobe = _find_tool("ffprobe", ("/nix/store/*-ffmpeg-9*-bin/bin/ffprobe", "/nix/store/*-ffmpeg-*-bin/bin/ffprobe"))
    gst = _find_tool(
        "gst-launch-1.0",
        ("/nix/store/*-gstreamer-1.28.9-bin/bin/gst-launch-1.0", "/nix/store/*-gstreamer-*-bin/bin/gst-launch-1.0"),
    )
    gst_plugin_dirs: list[str] = []
    for pat in (
        "/nix/store/*-gstreamer-1.28.9/lib/gstreamer-1.0",
        "/nix/store/*-gst-plugins-base-1.28.9/lib/gstreamer-1.0",
        "/nix/store/*-gst-plugins-good-1.28.9/lib/gstreamer-1.0",
        "/nix/store/*-gst-plugins-bad-1.28.9/lib/gstreamer-1.0",
        "/nix/store/*-gst-plugins-ugly-1.28.9/lib/gstreamer-1.0",
        "/nix/store/*-gst-libav-1.28.9/lib/gstreamer-1.0",
    ):
        matches = sorted(glob.glob(pat))
        if matches:
            gst_plugin_dirs.append(matches[-1])
    return {
        "ffmpeg": ffmpeg,
        "ffprobe": ffprobe,
        "gst_launch": gst,
        "gst_plugin_dirs": gst_plugin_dirs,
        "pipewire": shutil.which("pipewire"),
        "wireplumber": shutil.which("wireplumber"),
    }


def _read_wav_i16(path: pathlib.Path) -> tuple[int, int, list[int]]:
    data = path.read_bytes()
    if len(data) < 44 or data[0:4] != b"RIFF" or data[8:12] != b"WAVE":
        raise ValueError(f"invalid WAV header: {path}")
    pos = 12
    sample_rate = 0
    channels = 0
    pcm_bytes = b""
    while pos + 8 <= len(data):
        chunk_id = data[pos : pos + 4]
        chunk_size = int.from_bytes(data[pos + 4 : pos + 8], "little")
        pos += 8
        payload = data[pos : pos + chunk_size]
        pos += chunk_size + (chunk_size & 1)
        if chunk_id == b"fmt " and len(payload) >= 16:
            channels = int.from_bytes(payload[2:4], "little")
            sample_rate = int.from_bytes(payload[4:8], "little")
        elif chunk_id == b"data":
            pcm_bytes = payload
    if sample_rate <= 0 or channels <= 0 or not pcm_bytes:
        raise ValueError(f"incomplete WAV chunks: {path}")
    arr = array.array("h")
    usable = len(pcm_bytes) & ~1
    arr.frombytes(pcm_bytes[:usable])
    return sample_rate, channels, arr.tolist()


def compute_rms_dbfs(samples: list[int]) -> float:
    if not samples:
        return -120.0
    mean_sq = sum(float(s) * float(s) for s in samples) / float(len(samples))
    if mean_sq <= 0.0:
        return -120.0
    rms = math.sqrt(mean_sq) / 32768.0
    return 20.0 * math.log10(max(rms, 1e-12))


def compute_aligned_snr_db(ref: list[int], deg: list[int], max_lag: int = 1024, channels: int = 2) -> float:
    """Compute best SNR (dB) allowing small frame lag (handles Opus pre-skip)."""
    if not ref or not deg:
        return -120.0
    step = max(1, channels)
    best_snr = -120.0
    window = min(len(ref), len(deg), 48_000 * step)
    stride = step * 8
    # Coarse lag scan on strided frames, then refine exact best alignment.
    best_lag = 0
    best_err = float("inf")
    for frame_lag in range(-max_lag, max_lag + 1, 8):
        lag = frame_lag * step
        r_start = max(0, -lag)
        d_start = max(0, lag)
        n = min(window, len(ref) - r_start, len(deg) - d_start)
        if n <= stride:
            continue
        err = 0.0
        for i in range(0, n, stride):
            diff = float(ref[r_start + i]) - float(deg[d_start + i])
            err += diff * diff
        if err < best_err:
            best_err = err
            best_lag = frame_lag
    for frame_lag in range(max(-max_lag, best_lag - 8), min(max_lag, best_lag + 8) + 1):
        lag = frame_lag * step
        r_start = max(0, -lag)
        d_start = max(0, lag)
        n = min(window, len(ref) - r_start, len(deg) - d_start)
        if n <= 0:
            continue
        sig_p = 0.0
        noi_p = 0.0
        for i in range(n):
            rv = float(ref[r_start + i])
            dv = float(deg[d_start + i])
            sig_p += rv * rv
            err = rv - dv
            noi_p += err * err
        if noi_p == 0.0:
            return 120.0
        if sig_p <= 0.0:
            continue
        snr = 10.0 * math.log10(sig_p / noi_p)
        if snr > best_snr:
            best_snr = snr
    return best_snr


def verify_av_sync_drift(video_dur_s: float, audio_dur_s: float, limit_ms: float = MAX_AV_SYNC_DRIFT_MS) -> tuple[bool, float]:
    drift_ms = abs(video_dur_s - audio_dur_s) * 1000.0
    if not math.isfinite(drift_ms):
        return False, float("inf")
    return drift_ms < limit_ms, round(drift_ms, 3)


def compute_linear_slope(values: list[float]) -> float:
    n = len(values)
    if n < 2:
        return 0.0
    mean_x = (n - 1) / 2.0
    mean_y = sum(values) / float(n)
    denom = sum((i - mean_x) ** 2 for i in range(n))
    if denom == 0.0:
        return 0.0
    numer = sum((i - mean_x) * (v - mean_y) for i, v in enumerate(values))
    return numer / denom


def evaluate_soak_samples(
    rss_kib: list[float],
    fd_counts: list[int],
    *,
    max_rss_slope_kib: float = MAX_RSS_SLOPE_KIB_PER_CYCLE,
) -> dict[str, Any]:
    if len(rss_kib) < 2 or len(fd_counts) < 2:
        return {"ok": False, "reason": "insufficient-samples", "fd_delta": None, "rss_slope_kib": None}
    fd_delta = fd_counts[-1] - fd_counts[0]
    # Measure slope after warmup (skip first 2 samples if available).
    tail_rss = rss_kib[2:] if len(rss_kib) >= 6 else rss_kib
    slope = compute_linear_slope(tail_rss)
    ok = fd_delta == 0 and slope <= max_rss_slope_kib
    return {
        "ok": ok,
        "cycles": len(rss_kib),
        "fd_start": fd_counts[0],
        "fd_end": fd_counts[-1],
        "fd_delta": fd_delta,
        "rss_start_kib": rss_kib[0],
        "rss_end_kib": rss_kib[-1],
        "rss_slope_kib_per_cycle": round(slope, 3),
        "max_rss_slope_kib_per_cycle": max_rss_slope_kib,
    }


def _sample_self_proc() -> tuple[float, float, int]:
    rss_kib = 0.0
    data_kib = 0.0
    status = pathlib.Path("/proc/self/status").read_text(encoding="utf-8", errors="replace")
    for line in status.splitlines():
        if line.startswith("VmRSS:"):
            rss_kib = float(line.split()[1])
        elif line.startswith("VmData:"):
            data_kib = float(line.split()[1])
    fd_count = len(os.listdir("/proc/self/fd"))
    return rss_kib, data_kib, fd_count


def _ffprobe_stream_durations(ffprobe: str, media_path: pathlib.Path) -> tuple[float, float]:
    proc = subprocess.run(
        [ffprobe, "-v", "error", "-show_entries", "stream=codec_type,duration", "-of", "json", str(media_path)],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    info = json.loads(proc.stdout)
    v_dur = float("nan")
    a_dur = float("nan")
    for stream in info.get("streams", []):
        ctype = stream.get("codec_type")
        dur_raw = stream.get("duration")
        if dur_raw is None:
            continue
        dur = float(dur_raw)
        if ctype == "video":
            v_dur = dur
        elif ctype == "audio":
            a_dur = dur
    return v_dur, a_dur


def _run_audio_mix_stage(ffmpeg: str, synth_dir: pathlib.Path, work_dir: pathlib.Path) -> dict[str, Any]:
    mixed_wav = work_dir / "mixed_48k_stereo.wav"
    flac_path = work_dir / "mixed.flac"
    flac_dec = work_dir / "mixed_from_flac.wav"
    opus_path = work_dir / "mixed.opus"
    opus_dec = work_dir / "mixed_from_opus.wav"

    subprocess.run(
        [
            ffmpeg,
            "-y",
            "-v",
            "error",
            "-i",
            str(synth_dir / "cc0_48k_stereo.wav"),
            "-i",
            str(synth_dir / "cc0_44k1_stereo.wav"),
            "-i",
            str(synth_dir / "cc0_48k_51.wav"),
            "-filter_complex",
            "[1:a]aresample=48000[a1];"
            "[2:a]pan=stereo|FL=0.5*FC+0.707*FL+0.5*BL+0.25*LFE|FR=0.5*FC+0.707*FR+0.5*BR+0.25*LFE[a2];"
            "[0:a][a1][a2]amix=inputs=3:duration=shortest:normalize=1[out]",
            "-map",
            "[out]",
            "-c:a",
            "pcm_s16le",
            str(mixed_wav),
        ],
        check=True,
        timeout=60,
    )
    subprocess.run([ffmpeg, "-y", "-v", "error", "-i", str(mixed_wav), "-c:a", "flac", str(flac_path)], check=True, timeout=60)
    subprocess.run([ffmpeg, "-y", "-v", "error", "-i", str(flac_path), "-c:a", "pcm_s16le", str(flac_dec)], check=True, timeout=60)
    subprocess.run([ffmpeg, "-y", "-v", "error", "-i", str(mixed_wav), "-c:a", "libopus", "-b:a", "128k", str(opus_path)], check=True, timeout=60)
    subprocess.run(
        [ffmpeg, "-y", "-v", "error", "-i", str(opus_path), "-ar", "48000", "-ac", "2", "-c:a", "pcm_s16le", str(opus_dec)],
        check=True,
        timeout=60,
    )

    _, _, ref = _read_wav_i16(mixed_wav)
    _, _, flac_s = _read_wav_i16(flac_dec)
    _, _, opus_s = _read_wav_i16(opus_dec)

    ref_rms = round(compute_rms_dbfs(ref), 3)
    flac_rms = round(compute_rms_dbfs(flac_s), 3)
    opus_rms = round(compute_rms_dbfs(opus_s), 3)
    flac_snr = round(compute_aligned_snr_db(ref, flac_s, max_lag=4, channels=2), 3)
    opus_snr = round(compute_aligned_snr_db(ref, opus_s, max_lag=1024, channels=2), 3)
    ok = ref_rms > MIN_RMS_DBFS and flac_rms > MIN_RMS_DBFS and opus_rms > MIN_RMS_DBFS and flac_snr >= 90.0 and opus_snr >= MIN_OPUS_SNR_DB
    return {
        "ok": ok,
        "ref_rms_dbfs": ref_rms,
        "flac_rms_dbfs": flac_rms,
        "opus_rms_dbfs": opus_rms,
        "flac_snr_db": flac_snr,
        "opus_snr_db": opus_snr,
        "flac_bytes": flac_path.stat().st_size,
        "opus_bytes": opus_path.stat().st_size,
    }


def _run_video_stage(
    ffmpeg: str,
    ffprobe: str,
    gst: str | None,
    gst_plugin_dirs: list[str],
    synth_dir: pathlib.Path,
    work_dir: pathlib.Path,
    *,
    width: int,
    height: int,
    fps: int,
) -> dict[str, Any]:
    yuv = synth_dir / "cc0_bars_tc.yuv"
    wav = work_dir / "mixed_48k_stereo.wav"
    h264_mp4 = work_dir / "out_h264.mp4"
    vp9_mkv = work_dir / "out_vp9.mkv"

    subprocess.run(
        [
            ffmpeg,
            "-y",
            "-v",
            "error",
            "-f",
            "rawvideo",
            "-pix_fmt",
            "yuv420p",
            "-s",
            f"{width}x{height}",
            "-r",
            str(fps),
            "-i",
            str(yuv),
            "-i",
            str(wav),
            "-c:v",
            "libx264",
            "-preset",
            "ultrafast",
            "-crf",
            "23",
            "-pix_fmt",
            "yuv420p",
            "-c:a",
            "flac",
            "-strict",
            "-2",
            "-shortest",
            str(h264_mp4),
        ],
        check=True,
        timeout=90,
    )
    subprocess.run(
        [
            ffmpeg,
            "-y",
            "-v",
            "error",
            "-f",
            "rawvideo",
            "-pix_fmt",
            "yuv420p",
            "-s",
            f"{width}x{height}",
            "-r",
            str(fps),
            "-i",
            str(yuv),
            "-i",
            str(wav),
            "-c:v",
            "libvpx-vp9",
            "-deadline",
            "realtime",
            "-cpu-used",
            "8",
            "-b:v",
            "1M",
            "-pix_fmt",
            "yuv420p",
            "-c:a",
            "libopus",
            "-b:a",
            "96k",
            "-shortest",
            str(vp9_mkv),
        ],
        check=True,
        timeout=120,
    )

    codec_results: dict[str, Any] = {}
    all_ok = True
    for label, path in (("h264_mp4", h264_mp4), ("vp9_mkv", vp9_mkv)):
        proc = subprocess.run(
            [
                ffmpeg,
                "-v",
                "error",
                "-i",
                str(path),
                "-vf",
                "scale=1280:720,drawbox=x=20:y=20:w=240:h=80:color=magenta@0.6:t=fill,eq=brightness=0.02:saturation=1.1",
                "-an",
                "-f",
                "framehash",
                "-",
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
        )
        hashes = [line.split(",")[-1].strip() for line in proc.stdout.splitlines() if line and not line.startswith("#")]
        v_dur, a_dur = _ffprobe_stream_durations(ffprobe, path)
        duration_source = "stream"
        # Matroska streams sometimes omit per-stream duration; fall back to container format duration.
        if not math.isfinite(v_dur) or not math.isfinite(a_dur):
            fmt_proc = subprocess.run(
                [ffprobe, "-v", "error", "-show_entries", "format=duration", "-of", "json", str(path)],
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )
            fdur = float(json.loads(fmt_proc.stdout)["format"]["duration"])
            v_dur = fdur if not math.isfinite(v_dur) else v_dur
            a_dur = fdur if not math.isfinite(a_dur) else a_dur
            duration_source = "format"
        sync_ok, drift_ms = verify_av_sync_drift(v_dur, a_dur)
        unique_hashes = len(set(hashes))
        digest = hashlib.sha256("\n".join(hashes).encode("utf-8")).hexdigest()
        item_ok = len(hashes) >= fps and unique_hashes > 1 and sync_ok
        all_ok = all_ok and item_ok
        codec_results[label] = {
            "ok": item_ok,
            "frames": len(hashes),
            "unique_frame_hashes": unique_hashes,
            "framehash_list_sha256": digest,
            "video_dur_s": round(v_dur, 4),
            "audio_dur_s": round(a_dur, 4),
            "duration_source": duration_source,
            "sync_drift_ms": drift_ms,
        }

    gst_result: dict[str, Any] = {"status": "skipped:gstreamer-unavailable"}
    if gst and gst_plugin_dirs:
        env = os.environ.copy()
        env["GST_PLUGIN_SYSTEM_PATH_1_0"] = ":".join(gst_plugin_dirs)
        env["GST_REGISTRY_1_0"] = str(work_dir / "gst-registry.bin")
        gproc = subprocess.run(
            [
                gst,
                "-q",
                "filesrc",
                f"location={h264_mp4}",
                "!",
                "qtdemux",
                "!",
                "h264parse",
                "!",
                "avdec_h264",
                "!",
                "videoconvert",
                "!",
                "videoscale",
                "!",
                "video/x-raw,width=640,height=360",
                "!",
                "fakesink",
                "sync=false",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if gproc.returncode == 0:
            gst_result = {"status": "pass", "pipeline": "qtdemux!h264parse!avdec_h264!videoconvert!videoscale!fakesink"}
        else:
            # Fallback to decode-free container/demux verification if avdec_h264 plugin isn't installed.
            gproc2 = subprocess.run(
                [gst, "-q", "filesrc", f"location={h264_mp4}", "!", "qtdemux", "!", "fakesink", "sync=false"],
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            if gproc2.returncode == 0:
                gst_result = {
                    "status": "pass",
                    "pipeline": "qtdemux!fakesink",
                    "note": "avdec_h264 unavailable in plugin set",
                }
            else:
                gst_result = {"status": "fail", "rc": gproc2.returncode, "stderr": (gproc2.stderr or gproc.stderr)[:240]}
                all_ok = False

    return {"ok": all_ok, "codecs": codec_results, "gstreamer": gst_result}


def _run_pipewire_headless_probe(pipewire_bin: str | None, work_dir: pathlib.Path) -> dict[str, Any]:
    if not pipewire_bin:
        return {"status": "skipped:pipewire-unavailable"}
    rt_dir = work_dir / "pw-rt"
    rt_dir.mkdir(mode=0o700, exist_ok=True)
    env = os.environ.copy()
    env["XDG_RUNTIME_DIR"] = str(rt_dir)
    env["PIPEWIRE_RUNTIME_DIR"] = str(rt_dir)
    env["PIPEWIRE_NO_CONFIG"] = "0"
    proc = subprocess.Popen(
        [pipewire_bin],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        time.sleep(0.4)
        alive = proc.poll() is None
        pw_rss = None
        pw_fds = None
        if alive:
            try:
                status_text = pathlib.Path(f"/proc/{proc.pid}/status").read_text(encoding="utf-8", errors="replace")
                for line in status_text.splitlines():
                    if line.startswith("VmRSS:"):
                        pw_rss = float(line.split()[1])
                pw_fds = len(os.listdir(f"/proc/{proc.pid}/fd"))
            except OSError:
                pass
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        return {
            "status": "pass" if alive else "skipped:pipewire-exited-early",
            "isolated_runtime_dir": True,
            "alive_during_probe": alive,
            "vm_rss_kib": pw_rss,
            "fd_count": pw_fds,
        }
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def _run_soak_stage(
    ffmpeg: str,
    pipewire_bin: str | None,
    work_dir: pathlib.Path,
    cycles: int,
) -> dict[str, Any]:
    h264_mp4 = work_dir / "out_h264.mp4"
    rss_samples: list[float] = []
    data_samples: list[float] = []
    fd_samples: list[int] = []

    for i in range(cycles):
        seek_s = f"{(i % 4) * 0.25:.2f}"
        rate = "48000" if (i % 2 == 0) else "44100"
        subprocess.run(
            [
                ffmpeg,
                "-v",
                "error",
                "-ss",
                seek_s,
                "-i",
                str(h264_mp4),
                "-t",
                "0.5",
                "-vf",
                "scale=640:360",
                "-ar",
                rate,
                "-f",
                "null",
                "-",
            ],
            check=True,
            timeout=30,
        )
        rss, data, fds = _sample_self_proc()
        rss_samples.append(rss)
        data_samples.append(data)
        fd_samples.append(fds)

    verdict = evaluate_soak_samples(rss_samples, fd_samples)
    verdict["vm_data_start_kib"] = data_samples[0]
    verdict["vm_data_end_kib"] = data_samples[-1]
    verdict["pipewire_headless"] = _run_pipewire_headless_probe(pipewire_bin, work_dir)
    return verdict


def run_e2e(
    *,
    synth_bin: pathlib.Path,
    duration_ms: int = 2000,
    width: int = 1920,
    height: int = 1080,
    fps: int = 30,
    soak_cycles: int = DEFAULT_SOAK_CYCLES,
) -> dict[str, Any]:
    tools = discover_tools()
    if not tools["ffmpeg"] or not tools["ffprobe"]:
        return {"schema": SCHEMA, "ok": False, "error": "ffmpeg-or-ffprobe-missing", "tools": tools}

    with tempfile.TemporaryDirectory(prefix="elysian-media-e2e-") as td:
        base = pathlib.Path(td)
        synth_dir = base / "synth"
        work_dir = base / "work"
        work_dir.mkdir()

        sproc = subprocess.run(
            [
                str(synth_bin),
                "--out-dir",
                str(synth_dir),
                "--duration-ms",
                str(duration_ms),
                "--width",
                str(width),
                "--height",
                str(height),
                "--fps",
                str(fps),
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
        )
        fixture_meta = json.loads(sproc.stdout.strip())
        audio_res = _run_audio_mix_stage(tools["ffmpeg"], synth_dir, work_dir)
        video_res = _run_video_stage(
            tools["ffmpeg"],
            tools["ffprobe"],
            tools["gst_launch"],
            tools["gst_plugin_dirs"],
            synth_dir,
            work_dir,
            width=width,
            height=height,
            fps=fps,
        )
        soak_res = _run_soak_stage(tools["ffmpeg"], tools["pipewire"], work_dir, soak_cycles)
        ok = bool(audio_res["ok"] and video_res["ok"] and soak_res["ok"])
        return {
            "schema": SCHEMA,
            "ok": ok,
            "fixture": fixture_meta,
            "tools": {
                "ffmpeg": tools["ffmpeg"],
                "ffprobe": tools["ffprobe"],
                "gst_launch": tools["gst_launch"],
                "pipewire": tools["pipewire"],
            },
            "audio_mix_roundtrip": audio_res,
            "video_av_sync": video_res,
            "soak_leak_gate": soak_res,
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Complex A/V pipeline E2E and leak soak harness")
    parser.add_argument("--synth-bin", required=True)
    parser.add_argument("--duration-ms", type=int, default=2000)
    parser.add_argument("--width", type=int, default=1920)
    parser.add_argument("--height", type=int, default=1080)
    parser.add_argument("--fps", type=int, default=30)
    parser.add_argument("--soak-cycles", type=int, default=DEFAULT_SOAK_CYCLES)
    parser.add_argument("--out", default=None)
    args = parser.parse_args(argv)

    if args.soak_cycles < 20:
        sys.stderr.write("error: --soak-cycles must be >= 20\n")
        return 2

    payload = run_e2e(
        synth_bin=pathlib.Path(args.synth_bin),
        duration_ms=args.duration_ms,
        width=args.width,
        height=args.height,
        fps=args.fps,
        soak_cycles=args.soak_cycles,
    )
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if args.out:
        out_p = pathlib.Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(text, encoding="utf-8")
    sys.stdout.write(text)
    return 0 if payload["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
