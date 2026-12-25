#!/usr/bin/env python3
"""Shrink-only monotonic conformance ratchet for the Elysian CUDA ecosystem.

Compares an observed conformance report JSON against the baseline ratchet JSON
(`formal/cuda-ecosystem-ratchet.json`). Stdlib-only.

Exit codes:
  0: pass (zero regressions, ceilings respected)
  1: ratchet violation (regression, missing suite, or ceiling breach)
  2: schema/input error (malformed JSON, unknown status/domain/backend, duplicates)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1

STATUS_RANK: dict[str, int] = {
    "fail": 0,
    "skipped": 1,
    "xfail": 2,
    "pass": 3,
}

VALID_DOMAINS = frozenset({"cuda-samples", "onnxruntime", "pytorch", "first-party"})
VALID_BACKENDS = frozenset(
    {
        "lavapipe",
        "amd-radv",
        "intel-anv",
        "nvidia-vulkan",
        "moltenvk",
        "windows-vulkan",
    }
)


class RatchetSchemaError(ValueError):
    """Raised when a baseline or observed JSON document violates the schema."""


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


def parse_snapshot(data: dict[str, Any], label: str) -> tuple[int, int, dict[tuple[str, str, str], str]]:
    """Validate snapshot schema and return (max_xfail, max_fail, suite_map)."""
    version = data.get("schema_version")
    if isinstance(version, bool) or version != SCHEMA_VERSION:
        raise RatchetSchemaError(f"{label}: schema_version must be {SCHEMA_VERSION}")

    max_xfail = _require_non_neg_int(data, "max_xfail", label)
    max_fail = _require_non_neg_int(data, "max_fail", label)

    suites_raw = data.get("suites")
    if not isinstance(suites_raw, list):
        raise RatchetSchemaError(f"{label}: 'suites' must be a list")

    suites: dict[tuple[str, str, str], str] = {}
    for idx, entry in enumerate(suites_raw):
        entry_label = f"{label}.suites[{idx}]"
        if not isinstance(entry, dict):
            raise RatchetSchemaError(f"{entry_label}: entry must be an object")
        domain = _require_non_empty_str(entry, "domain", entry_label)
        if domain not in VALID_DOMAINS:
            raise RatchetSchemaError(f"{entry_label}: unknown domain '{domain}'")
        suite_id = _require_non_empty_str(entry, "suite_id", entry_label)
        backend = _require_non_empty_str(entry, "backend", entry_label)
        if backend not in VALID_BACKENDS:
            raise RatchetSchemaError(f"{entry_label}: unknown backend '{backend}'")
        status = _require_non_empty_str(entry, "status", entry_label)
        if status not in STATUS_RANK:
            raise RatchetSchemaError(f"{entry_label}: unknown status '{status}'")

        key = (domain, suite_id, backend)
        if key in suites:
            raise RatchetSchemaError(
                f"{entry_label}: duplicate suite key {domain}/{suite_id}@{backend}"
            )
        suites[key] = status

    return max_xfail, max_fail, suites


def validate_ratchet(baseline: dict[str, Any], observed: dict[str, Any]) -> dict[str, Any]:
    """Compare observed snapshot against baseline shrink-only ratchet."""
    base_max_xfail, base_max_fail, base_suites = parse_snapshot(baseline, "baseline")
    _obs_max_xfail, _obs_max_fail, obs_suites = parse_snapshot(observed, "observed")

    regressions: list[dict[str, str | None]] = []
    improvements: list[dict[str, str]] = []

    for key, base_status in sorted(base_suites.items()):
        domain, suite_id, backend = key
        obs_status = obs_suites.get(key)
        if obs_status is None:
            regressions.append(
                {
                    "domain": domain,
                    "suite_id": suite_id,
                    "backend": backend,
                    "baseline": base_status,
                    "observed": None,
                }
            )
            continue
        if STATUS_RANK[obs_status] < STATUS_RANK[base_status]:
            regressions.append(
                {
                    "domain": domain,
                    "suite_id": suite_id,
                    "backend": backend,
                    "baseline": base_status,
                    "observed": obs_status,
                }
            )
        elif STATUS_RANK[obs_status] > STATUS_RANK[base_status]:
            improvements.append(
                {
                    "domain": domain,
                    "suite_id": suite_id,
                    "backend": backend,
                    "baseline": base_status,
                    "observed": obs_status,
                }
            )

    counts = {"pass": 0, "xfail": 0, "fail": 0, "skipped": 0}
    for status in obs_suites.values():
        counts[status] += 1

    xfail_ceiling_exceeded = counts["xfail"] > base_max_xfail
    fail_ceiling_exceeded = counts["fail"] > base_max_fail
    ok = not regressions and not xfail_ceiling_exceeded and not fail_ceiling_exceeded

    return {
        "ok": ok,
        "counts": counts,
        "max_xfail": base_max_xfail,
        "max_fail": base_max_fail,
        "xfail_ceiling_exceeded": xfail_ceiling_exceeded,
        "fail_ceiling_exceeded": fail_ceiling_exceeded,
        "regressions": regressions,
        "improvements": improvements,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate observed CUDA ecosystem results against the shrink-only ratchet."
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=Path("formal/cuda-ecosystem-ratchet.json"),
        help="Path to the baseline ratchet JSON file.",
    )
    parser.add_argument(
        "--observed",
        type=Path,
        required=True,
        help="Path to the observed conformance JSON file.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit verdict as JSON.",
    )
    args = parser.parse_args(argv)

    try:
        baseline = load_json_file(args.baseline)
        observed = load_json_file(args.observed)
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
            f"improvements={len(verdict['improvements'])} regressions={len(verdict['regressions'])}"
        )
        for reg in verdict["regressions"]:
            print(
                f"  REGRESSION {reg['domain']}/{reg['suite_id']}@{reg['backend']}: "
                f"{reg['baseline']} -> {reg['observed']}"
            )
        if verdict["xfail_ceiling_exceeded"]:
            print(
                f"  CEILING EXCEEDED: xfail {c['xfail']} > {verdict['max_xfail']}"
            )
        if verdict["fail_ceiling_exceeded"]:
            print(
                f"  CEILING EXCEEDED: fail {c['fail']} > {verdict['max_fail']}"
            )

    return 0 if verdict["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
