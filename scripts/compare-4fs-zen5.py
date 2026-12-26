#!/usr/bin/env python3
"""Paired A/B delta comparator for ``scripts/bench-4fs-zen5.py`` JSON outputs.

Compares a baseline JSON report against a candidate JSON report, validates
both inputs fail-closed via the ``bench-4fs-zen5.py`` schema rules, computes
exact ``speedup_x`` and ``delta_pct`` for entries measured in both runs, and
preserves ``pending_*`` / ``skipped_*`` entries honestly with ``null`` deltas.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import math
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
_BENCH_SCRIPT = Path(__file__).resolve().parent / "bench-4fs-zen5.py"


def _load_bench_mod() -> Any:
    spec = importlib.util.spec_from_file_location("bench_4fs_zen5_shared", _BENCH_SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to load {_BENCH_SCRIPT}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["bench_4fs_zen5_shared"] = mod
    spec.loader.exec_module(mod)
    return mod


def compare_reports(
    baseline: dict[str, Any],
    candidate: dict[str, Any],
    max_regression_pct: float | None = None,
) -> tuple[dict[str, Any], list[str]]:
    """Computes a validated paired-A/B delta report and optional regression failures."""
    bench_mod = _load_bench_mod()
    base_errs = bench_mod.validate_baseline(baseline)
    cand_errs = bench_mod.validate_baseline(candidate)
    if base_errs:
        raise ValueError("invalid baseline: " + "; ".join(base_errs))
    if cand_errs:
        raise ValueError("invalid candidate: " + "; ".join(cand_errs))
    if max_regression_pct is not None and (
        not math.isfinite(max_regression_pct) or max_regression_pct < 0.0
    ):
        raise ValueError("max_regression_pct must be finite and >= 0")

    base_map = {(e["fs"], e["benchmark"]): e for e in baseline["benchmarks"]}
    cand_map = {(e["fs"], e["benchmark"]): e for e in candidate["benchmarks"]}
    all_keys = sorted(set(base_map) | set(cand_map))

    deltas: list[dict[str, Any]] = []
    regressions: list[str] = []

    for fs, name in all_keys:
        b = base_map.get((fs, name))
        c = cand_map.get((fs, name))
        b_status = b["status"] if b else "absent_in_baseline"
        c_status = c["status"] if c else "absent_in_candidate"
        if b is not None and c is not None and b["status"] == "measured" and c["status"] == "measured":
            b_p50 = float(b["p50_ns"])
            c_p50 = float(c["p50_ns"])
            if b_p50 > 0.0 and c_p50 > 0.0:
                speedup_x = round(b_p50 / c_p50, 3)
                delta_pct = round(((c_p50 - b_p50) / b_p50) * 100.0, 2)
            elif b_p50 == 0.0 and c_p50 == 0.0:
                speedup_x = 1.0
                delta_pct = 0.0
            else:
                speedup_x = None
                delta_pct = None

            deltas.append(
                {
                    "fs": fs,
                    "benchmark": name,
                    "status": "compared",
                    "baseline_p50_ns": b_p50,
                    "candidate_p50_ns": c_p50,
                    "baseline_p50_gb_s": b.get("p50_gb_s"),
                    "candidate_p50_gb_s": c.get("p50_gb_s"),
                    "speedup_x": speedup_x,
                    "delta_pct": delta_pct,
                }
            )
            if (
                max_regression_pct is not None
                and delta_pct is not None
                and delta_pct > max_regression_pct
            ):
                regressions.append(
                    f"{fs}/{name}: regressed +{delta_pct:.2f}% (limit +{max_regression_pct:.2f}%)"
                )
        else:
            deltas.append(
                {
                    "fs": fs,
                    "benchmark": name,
                    "status": c_status if c is not None else b_status,
                    "baseline_p50_ns": b.get("p50_ns") if b else None,
                    "candidate_p50_ns": c.get("p50_ns") if c else None,
                    "speedup_x": None,
                    "delta_pct": None,
                }
            )

    report = {
        "schema_version": SCHEMA_VERSION,
        "baseline_host": baseline["host"],
        "candidate_host": candidate["host"],
        "max_regression_pct": max_regression_pct,
        "compared_count": sum(1 for d in deltas if d["status"] == "compared"),
        "deltas": deltas,
    }
    return report, regressions


def validate_delta_report(data: dict[str, Any]) -> list[str]:
    """Fail-closed validator for paired-A/B delta report JSON files."""
    errors: list[str] = []
    if data.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"unexpected schema_version: {data.get('schema_version')!r}")
    deltas = data.get("deltas")
    if not isinstance(deltas, list) or not deltas:
        errors.append("deltas must be a non-empty list")
        return errors
    compared = 0
    seen: set[tuple[str, str]] = set()
    for idx, row in enumerate(deltas):
        if not isinstance(row, dict):
            errors.append(f"deltas[{idx}] must be an object")
            continue
        key = (str(row.get("fs", "")), str(row.get("benchmark", "")))
        if not key[0] or not key[1]:
            errors.append(f"deltas[{idx}] missing fs or benchmark")
            continue
        if key in seen:
            errors.append(f"duplicate delta entry: {key}")
        seen.add(key)
        status = row.get("status")
        if status == "compared":
            compared += 1
            for field in ("baseline_p50_ns", "candidate_p50_ns"):
                val = row.get(field)
                if not isinstance(val, (int, float)) or not math.isfinite(val) or val < 0.0:
                    errors.append(f"{key} invalid {field}: {val!r}")
            sp = row.get("speedup_x")
            if sp is not None and (not isinstance(sp, (int, float)) or not math.isfinite(sp) or sp < 0.0):
                errors.append(f"{key} invalid speedup_x: {sp!r}")
        else:
            if row.get("speedup_x") is not None or row.get("delta_pct") is not None:
                errors.append(f"non-compared entry {key} must have null speedup_x and delta_pct")
    if data.get("compared_count") != compared:
        errors.append(f"compared_count mismatch: {data.get('compared_count')!r} != {compared}")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compare two 4-FS Zen 5 benchmark reports")
    parser.add_argument("--baseline", type=Path, default=None)
    parser.add_argument("--candidate", type=Path, default=None)
    parser.add_argument("--max-regression-pct", type=float, default=None)
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--check-delta", type=Path, default=None)
    args = parser.parse_args(argv)

    if args.check_delta is not None:
        data = json.loads(args.check_delta.read_text(encoding="utf-8"))
        errs = validate_delta_report(data)
        if errs:
            for err in errs:
                print(f"ERROR: {err}", file=sys.stderr)
            return 1
        print(f"delta: OK ({len(data['deltas'])} entries, compared={data['compared_count']})")
        return 0

    if args.baseline is None or args.candidate is None:
        print("ERROR: --baseline and --candidate are required", file=sys.stderr)
        return 2

    baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
    candidate = json.loads(args.candidate.read_text(encoding="utf-8"))
    report, regressions = compare_reports(baseline, candidate, args.max_regression_pct)
    text = json.dumps(report, indent=2) + "\n"
    if args.output is not None:
        args.output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    if regressions:
        for reg in regressions:
            print(f"REGRESSION: {reg}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
