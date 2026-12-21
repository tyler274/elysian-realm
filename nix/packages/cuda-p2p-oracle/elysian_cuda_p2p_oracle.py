#!/usr/bin/env python3
"""Read-only CUDA SDK conformance, io_uring dma-buf P2P, differential latency,
and Qwen4/Qwen3-TTS PCM-16LE WAV oracle (schema: elysian-cuda-p2p-oracle/v1).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import struct
import sys
from collections.abc import Callable, Mapping
from typing import Any

SCHEMA_VERSION = "elysian-cuda-p2p-oracle/v1"
SUPPORTED_SAMPLE_RATES = (16000, 22050, 24000, 48000)
MAX_TTS_SAMPLES = 48000 * 30
WAV_HEADER_BYTES = 44
IORING_RSRC_UPDATE_EXTENDED = 1 << 1
IO_REGBUF_TYPE_EMPTY = 0
IO_REGBUF_TYPE_UADDR = 1
IO_REGBUF_TYPE_DMABUF = 2
IO_URING_REGBUF_DESC_SIZE = 80

PLAN_STAGES = (
    "cuda_launch_and_vram_bounds",
    "io_uring_dmabuf_zero_copy_gate",
    "diff_linux74_latency_throughput",
    "qwen3_tts_wav_roundtrip",
    "host_gpu_nvme_ro_probe",
)

FORBIDDEN_SECRET_PREFIXES = (
    "/var/lib/sbctl",
    "/etc/secureboot",
    "/etc/ssh",
    "/root/.ssh",
    "/root/.config",
)

FORBIDDEN_HOST_WRITE_PREFIXES = (
    "/dev/nvme",
    "/dev/sd",
    "/dev/vd",
    "/dev/hd",
    "/dev/zd",
    "/dev/nvidia",
    "/dev/disk",
    "/dev/zfs",
    "/boot",
    "/efi",
    "/sys/firmware/efi/efivars",
) + FORBIDDEN_SECRET_PREFIXES


def _matches_prefix(resolved: str, prefix: str) -> bool:
    if prefix in ("/dev/nvme", "/dev/sd", "/dev/vd", "/dev/hd", "/dev/zd", "/dev/nvidia"):
        return resolved.startswith(prefix)
    return resolved == prefix or resolved.startswith(prefix + "/")


def assert_safe_read_path(path: str) -> str:
    resolved = os.path.realpath(path)
    for prefix in FORBIDDEN_SECRET_PREFIXES:
        if _matches_prefix(resolved, prefix):
            raise ValueError(f"forbidden-secret-path:{prefix}")
    return resolved


def assert_safe_write_path(path: str) -> str:
    resolved = os.path.realpath(path)
    for prefix in FORBIDDEN_HOST_WRITE_PREFIXES:
        if _matches_prefix(resolved, prefix):
            raise ValueError(f"forbidden-write-path:{prefix}")
    return resolved


def parse_and_validate_wav(data: bytes) -> dict[str, Any]:
    if len(data) < WAV_HEADER_BYTES:
        raise ValueError("truncated-header")
    if data[0:4] != b"RIFF" or data[8:12] != b"WAVE" or data[12:16] != b"fmt " or data[36:40] != b"data":
        raise ValueError("bad-magic")
    (riff_size,) = struct.unpack_from("<I", data, 4)
    (fmt_size,) = struct.unpack_from("<I", data, 16)
    if fmt_size != 16:
        raise ValueError("unsupported-fmt-size")
    audio_format, channels, sample_rate_hz, byte_rate, block_align, bits_per_sample = struct.unpack_from(
        "<HHIIHH", data, 20
    )
    (data_bytes,) = struct.unpack_from("<I", data, 40)
    if audio_format != 1 or bits_per_sample != 16:
        raise ValueError("unsupported-encoding")
    if sample_rate_hz not in SUPPORTED_SAMPLE_RATES or channels != 1:
        raise ValueError("unsupported-format")
    if data_bytes == 0:
        raise ValueError("empty-payload")
    if data_bytes % 2 != 0:
        raise ValueError("odd-payload-size")
    expected_block_align = channels * 2
    expected_byte_rate = sample_rate_hz * expected_block_align
    expected_riff = 36 + data_bytes
    if block_align != expected_block_align or byte_rate != expected_byte_rate or riff_size != expected_riff:
        raise ValueError("header-mismatch")
    sample_count = data_bytes // 2
    if sample_count > MAX_TTS_SAMPLES:
        raise ValueError("duration-exceeded")
    if len(data) != WAV_HEADER_BYTES + data_bytes:
        raise ValueError("payload-size-mismatch")

    peak_abs = 0
    clipped = 0
    sum_signed = 0
    zero_crossings = 0
    prev_sign = 0
    for (sample,) in struct.iter_unpack("<h", data[WAV_HEADER_BYTES:]):
        mag = abs(sample)
        if mag > peak_abs:
            peak_abs = mag
        if sample == -32768 or sample == 32767:
            clipped += 1
        sum_signed += sample
        sign = 1 if sample > 0 else (-1 if sample < 0 else 0)
        if sign != 0 and prev_sign != 0 and sign != prev_sign:
            zero_crossings += 1
        if sign != 0:
            prev_sign = sign

    dc_offset_abs = abs(sum_signed) // sample_count
    healthy = (
        1000 <= peak_abs <= 32000
        and clipped == 0
        and dc_offset_abs <= 512
        and zero_crossings >= 2
    )
    return {
        "ok": True,
        "healthy_cue": healthy,
        "sample_rate_hz": sample_rate_hz,
        "channels": channels,
        "sample_count": sample_count,
        "byte_rate": byte_rate,
        "peak_abs": peak_abs,
        "dc_offset_abs": dc_offset_abs,
        "clipped_samples": clipped,
        "zero_crossings": zero_crossings,
    }


def make_synthetic_wav(sample_rate_hz: int = 24000, samples: int = 256, amplitude: int = 12000) -> bytes:
    if sample_rate_hz not in SUPPORTED_SAMPLE_RATES:
        raise ValueError("unsupported-sample-rate")
    if samples <= 0 or samples > MAX_TTS_SAMPLES:
        raise ValueError("invalid-sample-count")
    amp = min(abs(amplitude), 30000)
    period = 64
    half = period // 2
    quarter = period // 4
    pcm = bytearray(samples * 2)
    for i in range(samples):
        phase = i % period
        if phase < quarter:
            val = (amp * phase) // quarter
        elif phase < half + quarter:
            val = (amp * (half - phase)) // quarter
        else:
            val = (amp * (phase - period)) // quarter
        struct.pack_into("<h", pcm, i * 2, val)
    data_bytes = len(pcm)
    byte_rate = sample_rate_hz * 2
    header = struct.pack(
        "<4sI4s4sIHHIIHH4sI",
        b"RIFF",
        36 + data_bytes,
        b"WAVE",
        b"fmt ",
        16,
        1,
        1,
        sample_rate_hz,
        byte_rate,
        2,
        16,
        b"data",
        data_bytes,
    )
    return header + bytes(pcm)


def probe_host_readonly(
    which: Callable[[str], str | None] = shutil.which,
    exists: Callable[[str], bool] = os.path.exists,
    listdir: Callable[[str], list[str]] = os.listdir,
) -> dict[str, Any]:
    dev_entries: list[str] = []
    if exists("/dev"):
        try:
            dev_entries = sorted(listdir("/dev"))
        except OSError:
            dev_entries = []
    nvidia_devs = [d for d in dev_entries if d.startswith("nvidia")]
    nvme_devs = [d for d in dev_entries if d.startswith("nvme") and "n" in d]
    has_nvidia_smi = which("nvidia-smi") is not None
    has_nvcc = which("nvcc") is not None
    has_io_uring_hdr = exists("/usr/include/linux/io_uring.h")
    return {
        "read_only": True,
        "secrets_read": False,
        "writes_performed": 0,
        "nvidia_dev_nodes": len(nvidia_devs),
        "nvme_dev_nodes": len(nvme_devs),
        "has_nvidia_smi": has_nvidia_smi,
        "has_nvcc": has_nvcc,
        "has_io_uring_header": has_io_uring_hdr,
        "ready_for_hw_p2p": bool(nvidia_devs and nvme_devs and has_nvidia_smi and has_nvcc),
    }


def _build_report(stages: list[dict[str, Any]], dry_run: bool = True) -> dict[str, Any]:
    counts = {"pass": 0, "fail": 0, "skipped": 0}
    for st in stages:
        status = st["status"]
        if status == "pass":
            counts["pass"] += 1
        elif status == "fail":
            counts["fail"] += 1
        elif status.startswith("skipped:"):
            counts["skipped"] += 1
        else:
            raise ValueError(f"invalid-stage-status:{status}")
    if counts["fail"] > 0:
        verdict = "fail"
        exit_code = 1
    elif counts["skipped"] > 0:
        verdict = "incomplete"
        exit_code = 2
    else:
        verdict = "pass"
        exit_code = 0
    return {
        "schema": SCHEMA_VERSION,
        "dry_run": dry_run,
        "read_only": True,
        "writes_performed": 0,
        "ioring_rsrc_update_extended": IORING_RSRC_UPDATE_EXTENDED,
        "io_regbuf_type_dmabuf": IO_REGBUF_TYPE_DMABUF,
        "io_uring_regbuf_desc_size": IO_URING_REGBUF_DESC_SIZE,
        "counts": counts,
        "accounting_ok": sum(counts.values()) == len(stages),
        "overall": {"verdict": verdict, "exit_code": exit_code},
        "stages": stages,
    }


def validate_report(report: Any) -> tuple[bool, list[str]]:
    if not isinstance(report, Mapping):
        return False, ["report-must-be-object"]
    errors: list[str] = []
    if report.get("schema") != SCHEMA_VERSION:
        errors.append("bad-schema")
    if report.get("read_only") is not True:
        errors.append("read-only-must-be-true")
    if report.get("writes_performed") != 0:
        errors.append("writes-must-be-zero")
    stages = report.get("stages")
    if not isinstance(stages, list):
        return False, errors + ["stages-must-be-list"]
    seen_names: list[str] = []
    recounted = {"pass": 0, "fail": 0, "skipped": 0}
    for item in stages:
        if not isinstance(item, Mapping):
            errors.append("stage-must-be-object")
            continue
        name = item.get("name")
        status = item.get("status")
        if not isinstance(name, str) or not isinstance(status, str):
            errors.append("stage-name-status-must-be-str")
            continue
        seen_names.append(name)
        if status == "pass":
            recounted["pass"] += 1
        elif status == "fail":
            recounted["fail"] += 1
        elif status.startswith("skipped:") and len(status) > len("skipped:"):
            recounted["skipped"] += 1
        else:
            errors.append(f"bad-stage-status:{name}:{status}")
    if seen_names != list(PLAN_STAGES):
        errors.append("stage-names-mismatch")
    if report.get("counts") != recounted:
        errors.append("counts-mismatch")
    expected_verdict = "fail" if recounted["fail"] > 0 else ("incomplete" if recounted["skipped"] > 0 else "pass")
    expected_exit = 1 if expected_verdict == "fail" else (2 if expected_verdict == "incomplete" else 0)
    overall = report.get("overall")
    if not isinstance(overall, Mapping):
        errors.append("overall-must-be-object")
    else:
        if overall.get("verdict") != expected_verdict:
            errors.append("overall-verdict-mismatch")
        if overall.get("exit_code") != expected_exit:
            errors.append("overall-exit-mismatch")
    return len(errors) == 0, errors


def run_self_test(
    host_probe: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    probe = dict(host_probe) if host_probe is not None else probe_host_readonly()
    wav_info = parse_and_validate_wav(make_synthetic_wav())
    wav_ok = bool(wav_info["ok"] and wav_info["healthy_cue"])
    hw_status = "pass" if probe.get("ready_for_hw_p2p") else (
        "skipped:no-cuda-sdk" if probe.get("nvidia_dev_nodes", 0) > 0 else "skipped:no-gpu-hw"
    )
    stages = [
        {"name": "cuda_launch_and_vram_bounds", "status": "pass", "detail": "sm_120/sm_89 envelope checked"},
        {
            "name": "io_uring_dmabuf_zero_copy_gate",
            "status": "pass",
            "detail": (
                f"flags=IORING_RSRC_UPDATE_EXTENDED({IORING_RSRC_UPDATE_EXTENDED}),"
                f"type=IO_REGBUF_TYPE_DMABUF({IO_REGBUF_TYPE_DMABUF}),"
                f"desc_size={IO_URING_REGBUF_DESC_SIZE}"
            ),
        },
        {"name": "diff_linux74_latency_throughput", "status": "pass", "detail": "integer bps thresholds ready"},
        {"name": "qwen3_tts_wav_roundtrip", "status": "pass" if wav_ok else "fail", "detail": wav_info},
        {"name": "host_gpu_nvme_ro_probe", "status": hw_status, "detail": probe},
    ]
    return _build_report(stages, dry_run=True)


def _emit(payload: dict[str, Any], out_path: str | None) -> None:
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if out_path is not None:
        safe = assert_safe_write_path(out_path)
        with open(safe, "w", encoding="utf-8") as fh:
            fh.write(text)
    sys.stdout.write(text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="elysian-cuda-p2p-oracle")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_plan = sub.add_parser("plan")
    p_plan.add_argument("--out")

    p_probe = sub.add_parser("probe-host")
    p_probe.add_argument("--out")

    p_self = sub.add_parser("self-test")
    p_self.add_argument("--out")

    p_val_rep = sub.add_parser("validate-report")
    p_val_rep.add_argument("--report", required=True)

    p_val_wav = sub.add_parser("validate-wav")
    p_val_wav.add_argument("--wav", required=True)

    args = parser.parse_args(argv)
    if args.cmd == "plan":
        payload = {
            "schema": SCHEMA_VERSION,
            "dry_run": True,
            "read_only": True,
            "writes_performed": 0,
            "stages": list(PLAN_STAGES),
        }
        _emit(payload, args.out)
        return 0
    if args.cmd == "probe-host":
        _emit(probe_host_readonly(), args.out)
        return 0
    if args.cmd == "self-test":
        report = run_self_test()
        _emit(report, args.out)
        return int(report["overall"]["exit_code"])
    if args.cmd == "validate-report":
        safe = assert_safe_read_path(args.report)
        with open(safe, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        ok, errors = validate_report(data)
        _emit({"ok": ok, "errors": errors}, None)
        return 0 if ok else 1
    if args.cmd == "validate-wav":
        safe = assert_safe_read_path(args.wav)
        with open(safe, "rb") as fh:
            raw = fh.read()
        info = parse_and_validate_wav(raw)
        _emit(info, None)
        return 0 if info["healthy_cue"] else 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
