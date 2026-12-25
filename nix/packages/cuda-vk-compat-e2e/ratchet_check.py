#!/usr/bin/env python3
"""Shrink-only xfail ratchet checker for cuda-compat-matrix.json (DAB-800).

Compares an observed compatibility matrix against a committed baseline:
  - Baseline `pass` -> observed `xfail` or `fail`: REGRESSION (error).
  - Baseline `xfail` -> observed `fail`: REGRESSION (error).
  - New entry in observed with `xfail` or `fail`: REGRESSION (error).
  - Missing baseline entry in observed (unless `--subset` is set): REGRESSION (error).
  - Observed `xfail` count > baseline `xfail` count (on compared entries): REGRESSION.
  - Baseline `xfail` -> observed `pass`: SHRINK / IMPROVEMENT (allowed).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

SCHEMA = "elysian-cuda-vk-compat-matrix/v1"
VALID_STATUSES = ("pass", "xfail", "fail")


def load_matrix(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path}: matrix root must be an object")
    return data


def flatten_entries(matrix: dict[str, Any]) -> dict[tuple[str, str, str], dict[str, Any]]:
    toolkits = matrix.get("toolkits")
    if not isinstance(toolkits, dict):
        raise ValueError("missing or invalid 'toolkits' object")
    flat: dict[tuple[str, str, str], dict[str, Any]] = {}
    for tk, linkages in toolkits.items():
        if not isinstance(linkages, dict):
            raise ValueError(f"toolkit {tk!r} must map linkage -> programs")
        for linkage, progs in linkages.items():
            if not isinstance(progs, dict):
                raise ValueError(f"toolkit {tk!r} linkage {linkage!r} must map program -> entry")
            for prog, entry in progs.items():
                if not isinstance(entry, dict):
                    raise ValueError(f"{tk}/{linkage}/{prog}: entry must be an object")
                status = entry.get("status")
                if status not in VALID_STATUSES:
                    raise ValueError(f"{tk}/{linkage}/{prog}: invalid status {status!r}")
                flat[(str(tk), str(linkage), str(prog))] = entry
    return flat


def validate_matrix_schema(matrix: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if matrix.get("schema") != SCHEMA:
        errors.append(f"unexpected schema: {matrix.get('schema')!r} (expected {SCHEMA!r})")
    try:
        entries = flatten_entries(matrix)
    except ValueError as exc:
        errors.append(str(exc))
        return errors
    for key, entry in sorted(entries.items()):
        if entry["status"] in ("xfail", "fail") and not entry.get("reason"):
            errors.append(f"{'/'.join(key)}: status {entry['status']!r} requires non-empty reason")
    return errors


def compare_matrices(
    baseline: dict[str, Any],
    observed: dict[str, Any],
    *,
    subset: bool = False,
) -> tuple[list[str], list[str]]:
    """Returns (errors, improvements)."""
    errors: list[str] = []
    errors.extend(f"baseline: {e}" for e in validate_matrix_schema(baseline))
    errors.extend(f"observed: {e}" for e in validate_matrix_schema(observed))
    if errors:
        return errors, []

    base_entries = flatten_entries(baseline)
    obs_entries = flatten_entries(observed)

    compared_keys = sorted(obs_entries.keys()) if subset else sorted(set(base_entries) | set(obs_entries))
    base_xfails = 0
    obs_xfails = 0
    improvements: list[str] = []

    for key in compared_keys:
        label = "/".join(key)
        base_entry = base_entries.get(key)
        obs_entry = obs_entries.get(key)

        if obs_entry is None:
            errors.append(f"missing entry in observed matrix: {label}")
            continue

        obs_status = obs_entry["status"]
        if obs_status == "xfail":
            obs_xfails += 1

        if base_entry is None:
            if obs_status != "pass":
                errors.append(
                    f"new non-passing entry disallowed ({obs_status}): {label} "
                    f"(reason={obs_entry.get('reason')!r})"
                )
            else:
                improvements.append(f"new pass: {label}")
            continue

        base_status = base_entry["status"]
        if base_status == "xfail":
            base_xfails += 1

        if base_status == "pass" and obs_status != "pass":
            errors.append(
                f"regression {base_status} -> {obs_status}: {label} "
                f"(reason={obs_entry.get('reason')!r})"
            )
        elif base_status == "xfail" and obs_status == "fail":
            # Allow a pre-existing baseline xfail recorded with the exact same
            # failure reason (e.g. a known silent golden_mismatch on main),
            # while rejecting any new/different failure mode.
            if obs_entry.get("reason") != base_entry.get("reason"):
                errors.append(
                    f"regression xfail -> fail: {label} "
                    f"(baseline_reason={base_entry.get('reason')!r} "
                    f"observed_reason={obs_entry.get('reason')!r})"
                )
        elif base_status == "xfail" and obs_status == "pass":
            improvements.append(f"xfail shrunk to pass: {label}")
        elif base_status == "fail" and obs_status == "fail":
            errors.append(f"unacceptable fail status in baseline and observed: {label}")

    if obs_xfails > base_xfails:
        errors.append(
            f"xfail count grew: baseline={base_xfails} < observed={obs_xfails} (ratchet is shrink-only)"
        )
    return errors, improvements


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, required=True, help="Committed cuda-compat-matrix.json")
    parser.add_argument("--observed", type=Path, required=True, help="Freshly observed matrix JSON")
    parser.add_argument(
        "--subset",
        action="store_true",
        help="Compare only toolkits/entries present in --observed (for per-PR subset runs)",
    )
    args = parser.parse_args(argv)

    baseline = load_matrix(args.baseline)
    observed = load_matrix(args.observed)
    errors, improvements = compare_matrices(baseline, observed, subset=args.subset)

    for imp in improvements:
        print(f"IMPROVEMENT: {imp}")
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    if improvements:
        print(
            "ratchet: OK (with improvements; update cuda-compat-matrix.json to lock in the smaller xfail set)"
        )
    else:
        print("ratchet: OK (no regressions, no new xfails)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
