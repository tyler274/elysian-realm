#!/usr/bin/env python3
"""Degraded-mode soak runner and non-regressing baseline gate (DAB-1648, M35.2).

Pure stdlib, argv-only (shell=False). Invokes the pure-safe elysian-degraded-soak
binary and validates deterministic results against tests/degraded-soak-baseline.json.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys

SCHEMA = "elysian-degraded-soak-baseline/v1"
REQUIRED_SCENARIOS = (
    "fs4_crash_replay",
    "surprise_hot_unplug",
    "multihop_vfio_revoke",
    "oom_pressure",
    "nfs_rdma_link_flap",
    "fault_lab_campaign",
)
REQUIRED_FS = ("elysia-zfs", "fs-xfs", "fs-f2fs", "fs-bcachefs")


def check_baseline(report: dict[str, object], baseline: dict[str, object]) -> list[str]:
    errs: list[str] = []
    if report["passed"] < baseline["passed"]:  # type: ignore[operator]
        errs.append(f"passed regressed: {report['passed']} < {baseline['passed']}")
    if report["pass_bps"] < baseline["pass_bps"]:  # type: ignore[operator]
        errs.append(f"pass_bps regressed: {report['pass_bps']} < {baseline['pass_bps']}")
    base_pass = {
        s["id"]
        for s in baseline.get("scenarios", [])  # type: ignore[union-attr]
        if s.get("passed") is True
    }
    curr = {
        s["id"]: s.get("passed")
        for s in report.get("scenarios", [])  # type: ignore[union-attr]
    }
    for sid in sorted(base_pass):
        if curr.get(sid) is not True:
            errs.append(f"scenario regressed: {sid} -> {curr.get(sid)}")
    return errs


def build_report(bin_path: Path) -> dict[str, object]:
    proc = subprocess.run(
        [str(bin_path), "run"],
        capture_output=True,
        text=True,
        shell=False,
        check=True,
        timeout=30,
    )
    raw = json.loads(proc.stdout)
    ids = tuple(s["id"] for s in raw["scenarios"])
    if ids != REQUIRED_SCENARIOS:
        raise ValueError(f"unexpected scenario set: {ids}")
    return {
        "schema": SCHEMA,
        "filesystems": list(REQUIRED_FS),
        "live_vm_injection": "vm_or_hardware_gated",
        "total": raw["total"],
        "passed": raw["passed"],
        "pass_bps": raw["pass_bps"],
        "scenarios": raw["scenarios"],
    }


def self_test() -> int:
    good = {
        "passed": 2,
        "pass_bps": 10000,
        "scenarios": [
            {"id": "fs4_crash_replay", "passed": True},
            {"id": "oom_pressure", "passed": True},
        ],
    }
    bad = {
        "passed": 1,
        "pass_bps": 5000,
        "scenarios": [
            {"id": "fs4_crash_replay", "passed": True},
            {"id": "oom_pressure", "passed": False},
        ],
    }
    assert not check_baseline(good, good)
    errs = check_baseline(bad, good)
    assert len(errs) == 3, errs
    print("self-test OK: regression_guard=true")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run degraded-mode soak suite")
    ap.add_argument("--bin", dest="bin_path", help="Path to elysian-degraded-soak binary")
    ap.add_argument("--write-baseline", help="Write baseline JSON to PATH")
    ap.add_argument("--baseline", help="Compare run against baseline JSON")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)

    if args.self_test:
        return self_test()
    if not args.bin_path:
        ap.error("--bin is required unless --self-test is set")

    report = build_report(Path(args.bin_path))
    if args.write_baseline:
        Path(args.write_baseline).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(
        f"degraded-soak: total={report['total']} passed={report['passed']} pass_bps={report['pass_bps']}"
    )
    if args.baseline:
        base = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
        errs = check_baseline(report, base)
        if errs:
            for e in errs:
                print(f"REGRESSION: {e}", file=sys.stderr)
            return 1
        print("baseline check: PASS (non-regressing)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
