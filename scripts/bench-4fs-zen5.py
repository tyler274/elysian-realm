#!/usr/bin/env python3
"""Unified 4-filesystem Zen 5 comparative benchmark runner and ratchet validator.

Covers Elysia pure-safe filesystem crates (``elysia-zfs``, ``fs-xfs``,
``fs-f2fs``, and ``fs-bcachefs`` when present) plus Linux host userspace
baselines (``mkfs.xfs``/``xfs_repair``, ``mkfs.ext4``/``e2fsck``,
``mkfs.f2fs``/``fsck.f2fs``, and ``bcachefs`` when installed).

All temporary images live under a ``tempfile.TemporaryDirectory``; no ``/dev/*``
devices are touched and ``shell=True`` is never used. Missing crates or tools
are reported honestly as ``pending_78a`` or ``skipped_tool_missing`` with
``null`` timing fields.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
DEFAULT_ROUNDS = 31
VALID_STATUSES = {"measured", "pending_78a", "skipped_tool_missing", "error"}
VALID_FILESYSTEMS = ("elysia-zfs", "fs-xfs", "fs-f2fs", "fs-bcachefs")


def percentile(samples: list[float], pct: float) -> float:
    """Computes nearest-rank percentile over a non-empty list of finite samples."""
    if not samples:
        raise ValueError("samples must be non-empty")
    if not (0.0 <= pct <= 100.0):
        raise ValueError("pct must be within [0, 100]")
    for val in samples:
        if not math.isfinite(val) or val < 0.0:
            raise ValueError(f"invalid sample value: {val!r}")
    ordered = sorted(samples)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo = int(math.floor(rank))
    hi = int(math.ceil(rank))
    if lo == hi:
        return ordered[lo]
    frac = rank - lo
    return ordered[lo] + (ordered[hi] - ordered[lo]) * frac


def summarize_samples_ns(samples_ns: list[float], payload_bytes: int | None = None) -> dict[str, Any]:
    """Summarizes nanosecond latency samples into p50/p95/p99 and optional GB/s."""
    p50 = percentile(samples_ns, 50.0)
    p95 = percentile(samples_ns, 95.0)
    p99 = percentile(samples_ns, 99.0)
    summary: dict[str, Any] = {
        "rounds": len(samples_ns),
        "p50_ns": round(p50, 2),
        "p95_ns": round(p95, 2),
        "p99_ns": round(p99, 2),
        "min_ns": round(min(samples_ns), 2),
        "max_ns": round(max(samples_ns), 2),
    }
    if payload_bytes is not None and p50 > 0.0:
        summary["payload_bytes"] = payload_bytes
        summary["p50_gb_s"] = round(payload_bytes / p50, 3)
    return summary


def detect_cpu_model() -> str:
    """Reads the host CPU model string from /proc/cpuinfo when available."""
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        for line in cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.lower().startswith("model name") and ":" in line:
                return line.split(":", 1)[1].strip()
    return platform.processor() or "unknown"


def _rust_bench_main(has_zfs: bool, has_xfs: bool, has_f2fs: bool, has_bcachefs: bool) -> str:
    lines: list[str] = [
        "use std::hint::black_box;",
        "use std::time::Instant;",
        "",
        "fn make_buf(len: usize) -> Vec<u8> {",
        "    let mut out = vec![0u8; len];",
        "    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;",
        "    for b in &mut out {",
        "        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);",
        "        *b = (x >> 33) as u8;",
        "    }",
        "    out",
        "}",
        "",
        "fn bench<F: FnMut()>(name: &str, fs: &str, payload: usize, rounds: usize, iters: usize, mut f: F) {",
        "    for _ in 0..3 { f(); }",
        "    let mut samples = Vec::with_capacity(rounds);",
        "    for _ in 0..rounds {",
        "        let t0 = Instant::now();",
        "        for _ in 0..iters { f(); }",
        "        let elapsed = t0.elapsed().as_nanos() as f64 / (iters as f64);",
        "        samples.push(elapsed);",
        "    }",
        "    let joined = samples.iter().map(|v| format!(\"{v:.2}\")).collect::<Vec<_>>().join(\",\");",
        "    println!(\"{{\\\"fs\\\":\\\"{fs}\\\",\\\"name\\\":\\\"{name}\\\",\\\"payload_bytes\\\":{payload},\\\"samples_ns\\\":[{joined}]}}\");",
        "}",
        "",
        "fn main() {",
        "    let rounds: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(31);",
        "    let b512 = make_buf(512);",
        "    let b4k = make_buf(4096);",
        "    let b64k = make_buf(65536);",
    ]
    if has_zfs:
        lines += [
            "    bench(\"fletcher4_native_512\", \"elysia-zfs\", 512, rounds, 5000, || { black_box(elysia_zfs::checksum::fletcher4_native(black_box(&b512)).unwrap()); });",
            "    bench(\"fletcher4_native_4k\", \"elysia-zfs\", 4096, rounds, 2000, || { black_box(elysia_zfs::checksum::fletcher4_native(black_box(&b4k)).unwrap()); });",
            "    bench(\"fletcher4_native_64k\", \"elysia-zfs\", 65536, rounds, 256, || { black_box(elysia_zfs::checksum::fletcher4_native(black_box(&b64k)).unwrap()); });",
            "    bench(\"fletcher2_native_64k\", \"elysia-zfs\", 65536, rounds, 256, || { black_box(elysia_zfs::checksum::fletcher2_native(black_box(&b64k)).unwrap()); });",
            "    bench(\"fletcher4_byteswap_64k\", \"elysia-zfs\", 65536, rounds, 256, || { black_box(elysia_zfs::checksum::fletcher4_byteswap(black_box(&b64k)).unwrap()); });",
        ]
    if has_xfs:
        lines += [
            "    bench(\"crc32c_512\", \"fs-xfs\", 512, rounds, 5000, || { black_box(fs_xfs::crc32c::crc32c(black_box(&b512))); });",
            "    bench(\"crc32c_4k\", \"fs-xfs\", 4096, rounds, 2000, || { black_box(fs_xfs::crc32c::crc32c(black_box(&b4k))); });",
            "    bench(\"crc32c_64k\", \"fs-xfs\", 65536, rounds, 256, || { black_box(fs_xfs::crc32c::crc32c(black_box(&b64k))); });",
        ]
    if has_f2fs:
        lines += [
            "    bench(\"f2fs_crc32_512\", \"fs-f2fs\", 512, rounds, 5000, || { black_box(fs_f2fs::crc::f2fs_crc32(black_box(&b512))); });",
            "    bench(\"f2fs_crc32_4k\", \"fs-f2fs\", 4096, rounds, 2000, || { black_box(fs_f2fs::crc::f2fs_crc32(black_box(&b4k))); });",
            "    bench(\"f2fs_crc32_64k\", \"fs-f2fs\", 65536, rounds, 256, || { black_box(fs_f2fs::crc::f2fs_crc32(black_box(&b64k))); });",
            "    let names: Vec<Vec<u8>> = (0..64).map(|i| format!(\"entry_{i:04}.dat\").into_bytes()).collect();",
            "    bench(\"dentry_hash_64_names\", \"fs-f2fs\", 64 * 14, rounds, 1000, || { let mut acc = 0u32; for n in &names { acc ^= fs_f2fs::crc::dentry_hash(black_box(n)); } black_box(acc); });",
        ]
    if has_bcachefs:
        lines += [
            "    // Placeholder hook: populated once Wave 78A lands crates/fs/fs-bcachefs.",
        ]
    lines += ["}"]
    return "\n".join(lines) + "\n"


def _run_rust_benches(
    elysia_repo: Path,
    f2fs_crate: Path | None,
    bcachefs_crate: Path | None,
    rounds: int,
    cargo_bin: str,
) -> list[dict[str, Any]]:
    zfs_path = elysia_repo / "crates" / "zfs" / "elysia-zfs"
    xfs_path = elysia_repo / "crates" / "fs" / "fs-xfs"
    f2fs_path = f2fs_crate if f2fs_crate is not None else (elysia_repo / "crates" / "fs" / "fs-f2fs")
    bcachefs_path = bcachefs_crate if bcachefs_crate is not None else (elysia_repo / "crates" / "fs" / "fs-bcachefs")

    has_zfs = (zfs_path / "Cargo.toml").is_file()
    has_xfs = (xfs_path / "Cargo.toml").is_file()
    has_f2fs = (f2fs_path / "Cargo.toml").is_file()
    has_bcachefs = (bcachefs_path / "Cargo.toml").is_file()

    results: list[dict[str, Any]] = []
    if has_zfs or has_xfs or has_f2fs:
        with tempfile.TemporaryDirectory(prefix="w78d-rust-bench-") as tmp:
            tdir = Path(tmp)
            deps = []
            if has_zfs:
                deps.append(f'elysia-zfs = {{ path = "{zfs_path}" }}')
            if has_xfs:
                deps.append(f'fs-xfs = {{ path = "{xfs_path}" }}')
            if has_f2fs:
                deps.append(f'fs-f2fs = {{ path = "{f2fs_path}" }}')
            cargo_toml = (
                '[package]\nname = "w78d-4fs-bench"\nversion = "0.1.0"\nedition = "2024"\n\n'
                "[workspace]\n\n[dependencies]\n" + "\n".join(deps) + "\n"
            )
            (tdir / "Cargo.toml").write_text(cargo_toml, encoding="utf-8")
            src_dir = tdir / "src"
            src_dir.mkdir()
            (src_dir / "main.rs").write_text(
                _rust_bench_main(has_zfs, has_xfs, has_f2fs, False),
                encoding="utf-8",
            )
            cmd = [
                cargo_bin,
                "run",
                "--release",
                "--quiet",
                "--target",
                "x86_64-unknown-linux-gnu",
                "--manifest-path",
                str(tdir / "Cargo.toml"),
                "--",
                str(rounds),
            ]
            proc = subprocess.run(cmd, text=True, capture_output=True)
            if proc.returncode != 0:
                raise RuntimeError(
                    f"Rust microbench failed (rc={proc.returncode}):\n{proc.stderr.strip()}"
                )
            for line in proc.stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                item = json.loads(line)
                summary = summarize_samples_ns(item["samples_ns"], item["payload_bytes"])
                results.append(
                    {
                        "fs": item["fs"],
                        "benchmark": item["name"],
                        "status": "measured",
                        **summary,
                    }
                )

    if not has_bcachefs:
        results.append(
            {
                "fs": "fs-bcachefs",
                "benchmark": "bcachefs_checksum_and_btree_baseline",
                "status": "pending_78a",
                "rounds": 0,
                "p50_ns": None,
                "p95_ns": None,
                "p99_ns": None,
            }
        )
    return results


def _time_cmd_rounds(cmd_factory: Any, rounds: int) -> list[float]:
    samples_ns: list[float] = []
    for _ in range(rounds):
        with tempfile.TemporaryDirectory(prefix="w78d-img-") as tmp:
            cmd = cmd_factory(Path(tmp))
            t0 = time.perf_counter_ns()
            subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            samples_ns.append(float(time.perf_counter_ns() - t0))
    return samples_ns


def _run_linux_baselines(rounds: int) -> list[dict[str, Any]]:
    linux_rounds = max(1, min(rounds, 5))
    out: list[dict[str, Any]] = []

    def probe_pair(name: str, fs_label: str, tools: list[str], factory: Any) -> None:
        missing = [t for t in tools if shutil.which(t) is None]
        if missing:
            out.append(
                {
                    "fs": fs_label,
                    "benchmark": name,
                    "status": "skipped_tool_missing",
                    "missing_tools": missing,
                    "rounds": 0,
                    "p50_ns": None,
                    "p95_ns": None,
                    "p99_ns": None,
                }
            )
            return
        samples = _time_cmd_rounds(factory, linux_rounds)
        out.append(
            {
                "fs": fs_label,
                "benchmark": name,
                "status": "measured",
                **summarize_samples_ns(samples),
            }
        )

    def xfs_factory(tmp: Path) -> list[str]:
        img = tmp / "xfs.img"
        with img.open("wb") as fh:
            fh.truncate(320 * 1024 * 1024)
        return ["mkfs.xfs", "-f", "-q", "-m", "crc=1", str(img)]

    def ext4_factory(tmp: Path) -> list[str]:
        img = tmp / "ext4.img"
        with img.open("wb") as fh:
            fh.truncate(64 * 1024 * 1024)
        return ["mkfs.ext4", "-F", "-q", str(img)]

    def f2fs_factory(tmp: Path) -> list[str]:
        img = tmp / "f2fs.img"
        with img.open("wb") as fh:
            fh.truncate(128 * 1024 * 1024)
        return ["mkfs.f2fs", "-f", "-q", str(img)]

    def bcachefs_factory(tmp: Path) -> list[str]:
        img = tmp / "bcachefs.img"
        with img.open("wb") as fh:
            fh.truncate(128 * 1024 * 1024)
        return ["bcachefs", "format", "--force", str(img)]

    probe_pair("linux_mkfs_xfs_crc1_320m", "fs-xfs", ["mkfs.xfs", "xfs_repair"], xfs_factory)
    probe_pair("linux_mkfs_ext4_64m", "linux-ext4", ["mkfs.ext4", "e2fsck"], ext4_factory)
    probe_pair("linux_mkfs_f2fs_128m", "fs-f2fs", ["mkfs.f2fs", "fsck.f2fs"], f2fs_factory)
    probe_pair("linux_bcachefs_format_128m", "fs-bcachefs", ["bcachefs"], bcachefs_factory)
    return out


def validate_baseline(data: dict[str, Any]) -> list[str]:
    """Fail-closed validator for ``tests/fs-4fs-zen5-baseline.json``."""
    errors: list[str] = []
    if data.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"unexpected schema_version: {data.get('schema_version')!r}")
    host = data.get("host")
    if not isinstance(host, dict) or not host.get("cpu_model") or not host.get("arch"):
        errors.append("missing host provenance (cpu_model, arch)")
    entries = data.get("benchmarks")
    if not isinstance(entries, list) or not entries:
        errors.append("benchmarks must be a non-empty list")
        return errors

    seen: set[tuple[str, str]] = set()
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            errors.append(f"entry[{idx}] must be an object")
            continue
        fs = entry.get("fs")
        bench = entry.get("benchmark")
        status = entry.get("status")
        if not fs or not bench:
            errors.append(f"entry[{idx}] missing fs or benchmark")
            continue
        key = (str(fs), str(bench))
        if key in seen:
            errors.append(f"duplicate entry: {key}")
        seen.add(key)
        if status not in VALID_STATUSES:
            errors.append(f"entry {key} invalid status: {status!r}")
            continue
        if status == "measured":
            for field in ("p50_ns", "p95_ns", "p99_ns"):
                val = entry.get(field)
                if not isinstance(val, (int, float)) or not math.isfinite(val) or val < 0.0:
                    errors.append(f"entry {key} invalid {field}: {val!r}")
            rounds = entry.get("rounds")
            if not isinstance(rounds, int) or rounds <= 0:
                errors.append(f"entry {key} must have rounds > 0")
            if (
                isinstance(entry.get("p50_ns"), (int, float))
                and isinstance(entry.get("p95_ns"), (int, float))
                and isinstance(entry.get("p99_ns"), (int, float))
                and not (entry["p50_ns"] <= entry["p95_ns"] <= entry["p99_ns"])
            ):
                errors.append(f"entry {key} violates p50 <= p95 <= p99")
        else:
            for field in ("p50_ns", "p95_ns", "p99_ns"):
                if entry.get(field) is not None:
                    errors.append(f"non-measured entry {key} must have null {field}")
            if entry.get("rounds", 0) != 0:
                errors.append(f"non-measured entry {key} must have rounds == 0")
    return errors


def build_plan(rounds: int) -> dict[str, Any]:
    """Returns a deterministic benchmark execution plan without running workloads."""
    return {
        "schema_version": SCHEMA_VERSION,
        "mode": "plan",
        "rounds": rounds,
        "filesystems": list(VALID_FILESYSTEMS),
        "linux_baselines": [
            "linux_mkfs_xfs_crc1_320m",
            "linux_mkfs_ext4_64m",
            "linux_mkfs_f2fs_128m",
            "linux_bcachefs_format_128m",
        ],
        "host": {
            "cpu_model": detect_cpu_model(),
            "arch": platform.machine(),
        },
        "device_writes": "forbidden",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Unified 4-filesystem Zen 5 benchmark suite")
    parser.add_argument("--mode", choices=("plan", "run"), default="plan")
    parser.add_argument("--rounds", type=int, default=DEFAULT_ROUNDS)
    parser.add_argument("--elysia-repo", type=Path, default=None)
    parser.add_argument("--f2fs-crate", type=Path, default=None)
    parser.add_argument("--bcachefs-crate", type=Path, default=None)
    parser.add_argument("--cargo", default="cargo")
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--check-baseline", type=Path, default=None)
    args = parser.parse_args(argv)

    if args.check_baseline is not None:
        data = json.loads(args.check_baseline.read_text(encoding="utf-8"))
        errors = validate_baseline(data)
        if errors:
            for err in errors:
                print(f"ERROR: {err}", file=sys.stderr)
            return 1
        print(f"baseline: OK ({len(data['benchmarks'])} entries)")
        return 0

    if args.rounds < 1:
        print("ERROR: --rounds must be >= 1", file=sys.stderr)
        return 2

    if args.mode == "plan":
        payload = build_plan(args.rounds)
        text = json.dumps(payload, indent=2) + "\n"
        if args.output is not None:
            args.output.write_text(text, encoding="utf-8")
        else:
            sys.stdout.write(text)
        return 0

    if args.elysia_repo is None or not args.elysia_repo.is_dir():
        print("ERROR: --elysia-repo is required and must exist in --mode run", file=sys.stderr)
        return 2

    benchmarks = _run_rust_benches(
        args.elysia_repo.resolve(),
        args.f2fs_crate.resolve() if args.f2fs_crate else None,
        args.bcachefs_crate.resolve() if args.bcachefs_crate else None,
        args.rounds,
        args.cargo,
    )
    linux_entries = _run_linux_baselines(args.rounds)
    payload = {
        "schema_version": SCHEMA_VERSION,
        "mode": "run",
        "hardware_blocked_note": "[hardware-blocked: DAB-638] bare-metal NVMe 4-FS I/O",
        "host": {
            "cpu_model": detect_cpu_model(),
            "arch": platform.machine(),
            "os": platform.platform(),
        },
        "benchmarks": benchmarks + linux_entries,
    }
    errors = validate_baseline(payload)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    text = json.dumps(payload, indent=2) + "\n"
    if args.output is not None:
        args.output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
