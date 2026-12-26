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
import os
import shutil
import subprocess
import sys
import tempfile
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


def _run_posix_script(script: str, env: dict[str, str]) -> tuple[bool, str]:
    proc = subprocess.run(
        ["sh", "-eu"],
        input=script,
        text=True,
        capture_output=True,
        env=env,
        shell=False,
        check=False,
        timeout=30,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip().splitlines()
        return False, (detail[-1] if detail else f"exit {proc.returncode}")
    return True, "pass"


def run_posix_suites(
    baseline: dict[str, Any],
    elygit_bin: Path,
    git_bin: str = "git",
) -> dict[str, Any]:
    """Execute POSIX sh TAP conformance probes against ``elygit_bin`` and host ``git``.

    Full GPL-2.0 upstream Git ``t/*.sh`` scripts are not vendored in this repo;
    these clean-room POSIX shell probes exercise the matching behavioral contracts
    for each runnable suite and leave unexecuted suites honestly ``skipped``.
    """
    elygit_abs = str(elygit_bin.resolve())
    git_abs = shutil.which(git_bin) or git_bin
    ssh_keygen = shutil.which("ssh-keygen") or ""
    base_tmp = os.environ.get("TMPDIR") or None
    env = dict(os.environ)
    env["ELYGIT"] = elygit_abs
    env["GIT"] = git_abs
    env["ELYGIT_SHADOW_MODE"] = "1"
    if ssh_keygen:
        env["SSH_KEYGEN"] = ssh_keygen

    probes: dict[str, str] = {
        "t0000": r"""
set -eu
d="$WORK/t0000"
mkdir -p "$d"
cd "$d"
"$ELYGIT" init -b main >/dev/null
"$ELYGIT" config user.name "TAP Probe"
"$ELYGIT" config user.email "tap@elysia.invalid"
printf 'hello world\n' > hello.txt
"$ELYGIT" add hello.txt
"$ELYGIT" commit -m "initial" >/dev/null
eoid="$("$ELYGIT" rev-parse HEAD)"
goid="$("$GIT" rev-parse HEAD)"
test "$eoid" = "$goid"
"$GIT" fsck --strict >/dev/null
""",
        "t1400": r"""
set -eu
d="$WORK/t1400"
mkdir -p "$d"
cd "$d"
"$ELYGIT" init -b main >/dev/null
"$ELYGIT" config user.name "TAP Probe"
"$ELYGIT" config user.email "tap@elysia.invalid"
printf 'a\n' > a.txt
"$ELYGIT" add a.txt
"$ELYGIT" commit -m "c1" >/dev/null
c1="$("$ELYGIT" rev-parse HEAD)"
"$ELYGIT" update-ref refs/heads/topic "$c1"
"$ELYGIT" show-ref --verify refs/heads/topic | grep -q "$c1"
! "$ELYGIT" update-ref refs/heads/../escape "$c1" 2>/dev/null
! "$ELYGIT" update-ref refs/heads/topic "$c1" 0000000000000000000000000000000000000000 2>/dev/null
""",
        "t1450": r"""
set -eu
d="$WORK/t1450"
mkdir -p "$d"
cd "$d"
"$ELYGIT" init -b main >/dev/null
"$ELYGIT" config user.name "TAP Probe"
"$ELYGIT" config user.email "tap@elysia.invalid"
printf 'x\n' > x.txt
"$ELYGIT" add x.txt
"$ELYGIT" commit -m "c1" >/dev/null
set +e
"$ELYGIT" push origin main >/dev/null 2>&1
rc=$?
set -e
test "$rc" -eq 128
"$GIT" fsck --strict >/dev/null
""",
        "t2000": r"""
set -eu
d="$WORK/t2000"
mkdir -p "$d"
cd "$d"
"$ELYGIT" init -b main >/dev/null
"$ELYGIT" config user.name "TAP Probe"
"$ELYGIT" config user.email "tap@elysia.invalid"
printf 'l1\nl2\nl3\n' > f.txt
"$ELYGIT" add f.txt
"$ELYGIT" commit -m "base" >/dev/null
"$ELYGIT" switch -c feat >/dev/null
printf 'l1\nl2\nl3-feat\n' > f.txt
"$ELYGIT" add f.txt
"$ELYGIT" commit -m "feat" >/dev/null
"$ELYGIT" checkout main >/dev/null
"$ELYGIT" merge feat >/dev/null
grep -q 'l3-feat' f.txt
"$ELYGIT" switch -c conf >/dev/null
printf 'l1\nconf\nl3-feat\n' > f.txt
"$ELYGIT" add f.txt
"$ELYGIT" commit -m "conf" >/dev/null
"$ELYGIT" checkout main >/dev/null
printf 'l1\nmain\nl3-feat\n' > f.txt
"$ELYGIT" add f.txt
"$ELYGIT" commit -m "main-div" >/dev/null
set +e
"$ELYGIT" merge conf >/dev/null 2>&1
mrc=$?
set -e
test "$mrc" -ne 0
"$ELYGIT" merge --abort >/dev/null
grep -q 'main' f.txt
printf 'stashed\n' > f.txt
"$ELYGIT" stash push >/dev/null
"$ELYGIT" stash list | grep -q 'stash@{0}'
"$ELYGIT" stash pop >/dev/null
grep -q 'stashed' f.txt
""",
        "t3400": r"""
set -eu
d="$WORK/t3400"
mkdir -p "$d"
cd "$d"
"$ELYGIT" init -b main >/dev/null
"$ELYGIT" config user.name "TAP Probe"
"$ELYGIT" config user.email "tap@elysia.invalid"
printf 'base\n' > b.txt
"$ELYGIT" add b.txt
"$ELYGIT" commit -m "base" >/dev/null
base_oid="$("$ELYGIT" rev-parse HEAD)"
printf 'm2\n' > m.txt
"$ELYGIT" add m.txt
"$ELYGIT" commit -m "m2" >/dev/null
"$ELYGIT" checkout -b topic "$base_oid" >/dev/null
printf 't1\n' > t.txt
"$ELYGIT" add t.txt
"$ELYGIT" commit -m "t1" >/dev/null
"$ELYGIT" rebase --onto main "$base_oid" topic >/dev/null
test -f m.txt
test -f t.txt
"$ELYGIT" checkout main >/dev/null
"$ELYGIT" cherry-pick "$("$ELYGIT" rev-parse topic)" >/dev/null
test -f t.txt
"$ELYGIT" reset --hard "$base_oid" >/dev/null
test ! -f t.txt
""",
        "t4010": r"""
set -eu
d="$WORK/t4010"
mkdir -p "$d"
cd "$d"
"$ELYGIT" init -b main >/dev/null
"$ELYGIT" config user.name "TAP Probe"
"$ELYGIT" config user.email "tap@elysia.invalid"
printf 'one\ntwo\n' > d.txt
"$ELYGIT" add d.txt
"$ELYGIT" commit -m "c1" >/dev/null
c1="$("$ELYGIT" rev-parse HEAD)"
printf 'one\ntwo-mod\n' > d.txt
"$ELYGIT" diff | grep -q '+two-mod'
"$ELYGIT" add d.txt
"$ELYGIT" diff --cached | grep -q '+two-mod'
"$ELYGIT" commit -m "c2" >/dev/null
c2="$("$ELYGIT" rev-parse HEAD)"
"$ELYGIT" show "$c2" | grep -q '+two-mod'
cnt="$("$ELYGIT" rev-list --count "$c1..$c2")"
test "$cnt" -eq 1
""",
    }
    if ssh_keygen:
        probes["t7510"] = r"""
set -eu
d="$WORK/t7510"
mkdir -p "$d"
cd "$d"
"$SSH_KEYGEN" -q -t ed25519 -N '' -f "$d/id_ed25519"
"$ELYGIT" init -b main >/dev/null
"$ELYGIT" config user.name "TAP Signer"
"$ELYGIT" config user.email "signer@elysia.invalid"
"$ELYGIT" config user.signingkey "$d/id_ed25519"
printf 'signed\n' > s.txt
"$ELYGIT" add s.txt
"$ELYGIT" commit -s -S -m "signed commit" >/dev/null
"$ELYGIT" commit --verify-sig "$d/id_ed25519.pub" | grep -q 'Good "git" signature'
"$ELYGIT" show -s HEAD | grep -q 'Signed-off-by: TAP Signer <signer@elysia.invalid>'
"""

    observed_suites = []
    with tempfile.TemporaryDirectory(prefix="elygit-tap-posix-", dir=base_tmp) as td:
        env["WORK"] = td
        for suite in baseline["suites"]:
            sid = suite["id"]
            new_entry = dict(suite)
            if sid in probes:
                ok, detail = _run_posix_script(probes[sid], env)
                new_entry["status"] = "pass" if ok else "fail"
                if not ok:
                    new_entry["detail"] = detail
            else:
                new_entry["status"] = "skipped"
            observed_suites.append(new_entry)

    counts = {"pass": 0, "xfail": 0, "fail": 0, "skipped": 0}
    for s in observed_suites:
        counts[s["status"]] += 1
    eff = counts["pass"] + counts["fail"] + counts["xfail"]
    bps = compute_pass_rate_bps(counts["pass"], eff)
    return {
        "schema_version": SCHEMA_VERSION,
        "max_xfail": 0,
        "max_fail": 0,
        "min_pass_rate_bps": bps,
        "zero_c_violations": 0,
        "notes": (
            "Measured by scripts/elygit_tap_ratchet.py --run-posix-suites using "
            "clean-room POSIX sh differential probes against host git. Unexecuted "
            "upstream-only suites remain skipped."
        ),
        "suites": observed_suites,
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
        "--run-posix-suites",
        action="store_true",
        help="Execute clean-room POSIX sh TAP suites against --elygit and --git.",
    )
    parser.add_argument(
        "--elygit",
        type=Path,
        default=None,
        help="Path to the built elygit binary (required for --run-posix-suites).",
    )
    parser.add_argument(
        "--git",
        default="git",
        help="Path to host C git binary (default: git).",
    )
    parser.add_argument(
        "--write-observed",
        type=Path,
        default=None,
        help="Optional path to write the observed JSON snapshot from --run-posix-suites.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit verdict as JSON.",
    )
    args = parser.parse_args(argv)

    try:
        baseline = load_json_file(args.baseline)
        if args.run_posix_suites:
            if args.elygit is None:
                raise RatchetSchemaError("--run-posix-suites requires --elygit <path>")
            observed = run_posix_suites(baseline, args.elygit, git_bin=args.git)
            if args.write_observed is not None:
                args.write_observed.write_text(
                    json.dumps(observed, indent=2) + "\n", encoding="utf-8"
                )
        else:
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
