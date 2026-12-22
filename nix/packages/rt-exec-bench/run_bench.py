#!/usr/bin/env python3
"""Run the comparative elysian-rt-exec latency benchmark and validate invariants."""

import argparse
import json
import subprocess
import sys


def validate_report(report: dict) -> list[str]:
    """Return a list of invariant violations, empty if healthy."""
    errors: list[str] = []
    required_top = [
        "ticks",
        "period_us",
        "bg_threads",
        "rt_core_no_alloc",
        "rt_hot_path_heap_allocs",
        "bridge_messages_received",
        "fifo_baseline",
        "elysian_rt_exec",
    ]
    for key in required_top:
        if key not in report:
            errors.append(f"missing top-level key: {key}")
    if errors:
        return errors

    if report["rt_core_no_alloc"] is not True:
        errors.append("rt_core_no_alloc must be true")
    if report["rt_hot_path_heap_allocs"] != 0:
        errors.append("rt_hot_path_heap_allocs must be 0")
    if report["bridge_messages_received"] <= 0:
        errors.append("bridge_messages_received must be > 0")

    required_metrics = [
        "p50_us",
        "p95_us",
        "p99_us",
        "p99_9_us",
        "max_us",
        "mean_us",
        "deadline_misses",
        "priority_inversions",
        "cbs_throttles",
    ]
    for section in ("fifo_baseline", "elysian_rt_exec"):
        data = report[section]
        section_ok = True
        for key in required_metrics:
            if key not in data:
                errors.append(f"missing {section}.{key}")
                section_ok = False
        if section_ok:
            if not (data["p50_us"] <= data["p95_us"] <= data["p99_us"] <= data["p99_9_us"] <= data["max_us"]):
                errors.append(f"{section} percentiles are not monotonic")

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, help="Path to compiled rt-exec-bench binary")
    parser.add_argument("--ticks", type=int, default=2000)
    parser.add_argument("--period-us", type=int, default=1000)
    parser.add_argument("--bg-threads", type=int, default=2)
    args = parser.parse_args()

    cmd = [
        args.bin,
        "--ticks",
        str(args.ticks),
        "--period-us",
        str(args.period_us),
        "--bg-threads",
        str(args.bg_threads),
    ]
    proc = subprocess.run(cmd, check=True, capture_output=True, text=True)
    report = json.loads(proc.stdout.strip())
    errors = validate_report(report)
    if errors:
        print(json.dumps({"ok": False, "errors": errors, "report": report}, indent=2))
        return 1

    print(json.dumps({"ok": True, "report": report}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
