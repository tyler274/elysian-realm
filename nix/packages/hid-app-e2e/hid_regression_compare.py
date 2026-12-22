#!/usr/bin/env python3
"""Differential regression comparator for `elysian-hid-app-e2e/v1` reports (`DAB-731`).

Compares a current run JSON against a baseline JSON using configurable latency
thresholds, optional exact frame-hash matching, and strict health/check parity.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

REPORT_SCHEMA = "elysian-hid-app-e2e/v1"
COMPARE_SCHEMA = "elysian-hid-regression-compare/v1"


def _load_report(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"failed to load report {path}: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema") != REPORT_SCHEMA:
        raise ValueError(f"invalid schema in {path}: expected {REPORT_SCHEMA!r}")
    for key in ("latencies_ms", "frame_hashes", "checks", "health"):
        if not isinstance(data.get(key), dict):
            raise ValueError(f"missing or non-object field {key!r} in {path}")
    return data


def compare_reports(
    baseline: dict[str, Any],
    current: dict[str, Any],
    *,
    max_latency_regression_pct: float = 25.0,
    max_latency_delta_ms: float = 1500.0,
    require_frame_match: bool = False,
) -> dict[str, Any]:
    if max_latency_regression_pct < 0 or max_latency_delta_ms < 0:
        raise ValueError("regression thresholds must be non-negative")

    regressions: list[dict[str, Any]] = []
    improvements: list[dict[str, Any]] = []
    frame_diffs: list[str] = []

    # 1. Check status parity (any pass -> non-pass is a regression).
    base_checks = baseline.get("checks", {})
    cur_checks = current.get("checks", {})
    for name in sorted(set(base_checks) | set(cur_checks)):
        b_st = base_checks.get(name, {}).get("status") if isinstance(base_checks.get(name), dict) else None
        c_st = cur_checks.get(name, {}).get("status") if isinstance(cur_checks.get(name), dict) else None
        if c_st == "fail":
            regressions.append({"kind": "check_fail", "name": name, "baseline": b_st, "current": c_st})
        elif b_st == "pass" and c_st != "pass":
            regressions.append({"kind": "check_regression", "name": name, "baseline": b_st, "current": c_st})

    # 2. Strict health invariants.
    cur_health = current.get("health", {})
    for metric in ("failed_system_units", "failed_user_units", "coredumps", "real_journal_errors"):
        val = cur_health.get(metric)
        if not isinstance(val, int) or isinstance(val, bool) or val != 0:
            regressions.append({"kind": "health_nonzero", "name": metric, "current": val})

    # 3. Per-stage latency regressions.
    base_lat = baseline.get("latencies_ms", {})
    cur_lat = current.get("latencies_ms", {})
    for stage in sorted(set(base_lat) & set(cur_lat)):
        b_val = float(base_lat[stage])
        c_val = float(cur_lat[stage])
        delta_ms = round(c_val - b_val, 2)
        pct = round(((c_val - b_val) / b_val) * 100.0, 2) if b_val > 0 else 0.0
        if delta_ms > max_latency_delta_ms and pct > max_latency_regression_pct:
            regressions.append(
                {
                    "kind": "latency_regression",
                    "stage": stage,
                    "baseline_ms": b_val,
                    "current_ms": c_val,
                    "delta_ms": delta_ms,
                    "pct": pct,
                }
            )
        elif delta_ms < -max_latency_delta_ms and pct < -max_latency_regression_pct:
            improvements.append(
                {
                    "stage": stage,
                    "baseline_ms": b_val,
                    "current_ms": c_val,
                    "delta_ms": delta_ms,
                    "pct": pct,
                }
            )

    # 4. Frame hash comparison (strict failure only when --require-frame-match).
    base_frames = baseline.get("frame_hashes", {})
    cur_frames = current.get("frame_hashes", {})
    for stem in sorted(set(base_frames) & set(cur_frames)):
        if base_frames[stem] != cur_frames[stem]:
            frame_diffs.append(stem)
            if require_frame_match:
                regressions.append(
                    {
                        "kind": "frame_hash_mismatch",
                        "frame": stem,
                        "baseline": base_frames[stem],
                        "current": cur_frames[stem],
                    }
                )

    ok = len(regressions) == 0
    return {
        "schema": COMPARE_SCHEMA,
        "thresholds": {
            "max_latency_regression_pct": max_latency_regression_pct,
            "max_latency_delta_ms": max_latency_delta_ms,
            "require_frame_match": require_frame_match,
        },
        "regressions": regressions,
        "improvements": improvements,
        "frame_hash_diffs": frame_diffs,
        "overall": {"verdict": "pass" if ok else "fail", "exit_code": 0 if ok else 1},
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline", required=True, help="Baseline hid-e2e-report.json path")
    p.add_argument("--current", required=True, help="Current hid-e2e-report.json path")
    p.add_argument("--max-latency-regression-pct", type=float, default=25.0)
    p.add_argument("--max-latency-delta-ms", type=float, default=1500.0)
    p.add_argument("--require-frame-match", action="store_true")
    p.add_argument("--out", help="Optional output JSON file path")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        baseline = _load_report(Path(args.baseline))
        current = _load_report(Path(args.current))
        result = compare_reports(
            baseline,
            current,
            max_latency_regression_pct=args.max_latency_regression_pct,
            max_latency_delta_ms=args.max_latency_delta_ms,
            require_frame_match=args.require_frame_match,
        )
    except ValueError as exc:
        print(json.dumps({"schema": COMPARE_SCHEMA, "error": str(exc)}, indent=2), file=sys.stderr)
        return 2

    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    print(text, end="")
    return int(result["overall"]["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
