#!/usr/bin/env python3
"""Shrink-only monotonic conformance ratchet for ElyGit TAP / t/*.sh suites.

Validates ``formal/elygit-tap-ratchet.json`` and optionally compares an
observed JSON report against the baseline. Stdlib-only.

Exit codes:
  0: pass (valid baseline, zero regressions, ceilings and zero-C respected)
  1: ratchet violation (regression, missing suite, ceiling breach, or C deps)
  2: schema/input error (malformed JSON, unknown category/crate/status, dups)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
BPS_SCALE = 10_000

STATUS_RANK: dict[str, int] = {
    "fail": 0,
    "skipped": 1,
    "xfail": 2,
    "pass": 3,
}

VALID_CATEGORIES = frozenset(
    {"core", "cli", "merge", "transport", "signing", "security"}
)
VALID_CRATES = frozenset(
    {
        "elygit-core",
        "elygit",
        "elygit-merge",
        "elygit-transport",
        "elygit-tap-harness",
    }
)


class RatchetSchemaError(ValueError):
    """Raised when a baseline or observed JSON snapshot violates the schema."""


def _require_non_neg_int(obj: dict[str, Any], key: str, label: str) -> int:
    if key not in obj:
        raise RatchetSchemaError(f"{label}: missing required key '{key}'")
    value = obj[key]
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise RatchetSchemaError(f"{label}: '{key}' must be a non-negative integer")
    return value


def _require_non_empty_str(obj: dict[str, Any], key: str, label: str) -> str:
    if key not in obj:
        raise RatchetSchemaError(f"{label}: missing required key '{key}'")
    value = obj[key]
    if not isinstance(value, str) or not value:
        raise RatchetSchemaError(f"{label}: '{key}' must be a non-empty string")
    return value


def load_json_file(path: Path) -> dict[str, Any]:
    """Load and parse a JSON object from disk."""
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise RatchetSchemaError(f"cannot read {path}: {exc}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RatchetSchemaError(f"invalid JSON in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise RatchetSchemaError(f"{path}: top-level JSON value must be an object")
    return data


def compute_pass_rate_bps(passed: int, effective_total: int) -> int:
    """Return basis-point pass rate in ``0..=10000`` (0 when no suites ran)."""
    if effective_total <= 0:
        return 0
    clamped = min(passed, effective_total)
    return (clamped * BPS_SCALE) // effective_total


def parse_snapshot(data: dict[str, Any], label: str) -> dict[str, Any]:
    """Validate snapshot schema and return normalized fields."""
    version = data.get("schema_version")
    if isinstance(version, bool) or version != SCHEMA_VERSION:
        raise RatchetSchemaError(f"{label}: schema_version must be {SCHEMA_VERSION}")

    max_xfail = _require_non_neg_int(data, "max_xfail", label)
    max_fail = _require_non_neg_int(data, "max_fail", label)
    min_pass_rate_bps = _require_non_neg_int(data, "min_pass_rate_bps", label)
    if min_pass_rate_bps > BPS_SCALE:
        raise RatchetSchemaError(
            f"{label}: 'min_pass_rate_bps' must be within 0..={BPS_SCALE}"
        )
    zero_c_violations = _require_non_neg_int(data, "zero_c_violations", label)

    suites_raw = data.get("suites")
    if not isinstance(suites_raw, list):
        raise RatchetSchemaError(f"{label}: 'suites' must be a list")

    suites: dict[str, str] = {}
    for idx, entry in enumerate(suites_raw):
        entry_label = f"{label}.suites[{idx}]"
        if not isinstance(entry, dict):
            raise RatchetSchemaError(f"{entry_label}: entry must be an object")
        suite_id = _require_non_empty_str(entry, "id", entry_label)
        _require_non_empty_str(entry, "name", entry_label)
        category = _require_non_empty_str(entry, "category", entry_label)
        if category not in VALID_CATEGORIES:
            raise RatchetSchemaError(f"{entry_label}: unknown category '{category}'")
        target_crate = _require_non_empty_str(entry, "target_crate", entry_label)
        if target_crate not in VALID_CRATES:
            raise RatchetSchemaError(
                f"{entry_label}: unknown target_crate '{target_crate}'"
            )
        status = _require_non_empty_str(entry, "status", entry_label)
        if status not in STATUS_RANK:
            raise RatchetSchemaError(f"{entry_label}: unknown status '{status}'")
        if suite_id in suites:
            raise RatchetSchemaError(f"{entry_label}: duplicate suite id '{suite_id}'")
        suites[suite_id] = status

    return {
        "max_xfail": max_xfail,
        "max_fail": max_fail,
        "min_pass_rate_bps": min_pass_rate_bps,
        "zero_c_violations": zero_c_violations,
        "suites": suites,
    }


def validate_ratchet(baseline: dict[str, Any], observed: dict[str, Any]) -> dict[str, Any]:
    """Compare observed snapshot against baseline shrink-only ratchet."""
    base = parse_snapshot(baseline, "baseline")
    obs = parse_snapshot(observed, "observed")

    regressions: list[dict[str, str | None]] = []
    improvements: list[dict[str, str]] = []

    for suite_id, base_status in sorted(base["suites"].items()):
        obs_status = obs["suites"].get(suite_id)
        if obs_status is None:
            regressions.append(
                {
                    "id": suite_id,
                    "baseline": base_status,
                    "observed": None,
                }
            )
            continue
        if STATUS_RANK[obs_status] < STATUS_RANK[base_status]:
            regressions.append(
                {
                    "id": suite_id,
                    "baseline": base_status,
                    "observed": obs_status,
                }
            )
        elif STATUS_RANK[obs_status] > STATUS_RANK[base_status]:
            improvements.append(
                {
                    "id": suite_id,
                    "baseline": base_status,
                    "observed": obs_status,
                }
            )

    counts = {"pass": 0, "xfail": 0, "fail": 0, "skipped": 0}
    for status in obs["suites"].values():
        counts[status] += 1

    effective = counts["pass"] + counts["fail"] + counts["xfail"]
    pass_rate_bps = compute_pass_rate_bps(counts["pass"], effective)

    xfail_exceeded = counts["xfail"] > base["max_xfail"]
    fail_exceeded = counts["fail"] > base["max_fail"]
    rate_below_floor = pass_rate_bps < base["min_pass_rate_bps"]
    c_deps_present = obs["zero_c_violations"] != 0

    ok = (
        not regressions
        and not xfail_exceeded
        and not fail_exceeded
        and not rate_below_floor
        and not c_deps_present
    )
    return {
        "ok": ok,
        "counts": counts,
        "pass_rate_bps": pass_rate_bps,
        "min_pass_rate_bps": base["min_pass_rate_bps"],
        "max_xfail": base["max_xfail"],
        "max_fail": base["max_fail"],
        "zero_c_violations": obs["zero_c_violations"],
        "xfail_ceiling_exceeded": xfail_exceeded,
        "fail_ceiling_exceeded": fail_exceeded,
        "rate_below_floor": rate_below_floor,
        "regressions": regressions,
        "improvements": improvements,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate ElyGit TAP / t/*.sh conformance ratchet."
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=Path("formal/elygit-tap-ratchet.json"),
        help="Path to the baseline ratchet JSON file.",
    )
    parser.add_argument(
        "--observed",
        type=Path,
        default=None,
        help="Optional observed JSON file (defaults to validating --baseline against itself).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit verdict as JSON.",
    )
    args = parser.parse_args(argv)

    try:
        baseline = load_json_file(args.baseline)
        observed = load_json_file(args.observed) if args.observed else baseline
        verdict = validate_ratchet(baseline, observed)
    except RatchetSchemaError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(verdict, indent=2, sort_keys=True))
    else:
        c = verdict["counts"]
        state = "PASS" if verdict["ok"] else "FAIL"
        print(
            f"{state}: pass={c['pass']} xfail={c['xfail']}/{verdict['max_xfail']} "
            f"fail={c['fail']}/{verdict['max_fail']} skipped={c['skipped']} "
            f"rate={verdict['pass_rate_bps']}bps/floor={verdict['min_pass_rate_bps']}bps "
            f"zero_c_violations={verdict['zero_c_violations']} "
            f"improvements={len(verdict['improvements'])} regressions={len(verdict['regressions'])}"
        )
    return 0 if verdict["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
