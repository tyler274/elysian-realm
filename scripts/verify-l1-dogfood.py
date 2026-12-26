#!/usr/bin/env python3
"""Pure-stdlib verifier for the M28.4 L1 sub-host dogfood baseline (DAB-1478).

Validates storage isolation invariants (/agents/elysian/{host,vms}, zero /tmp
or /rpool, zero ambient host secret paths), component schema completeness, and
honest [hardware-blocked] / [env-blocked] tagging for interactive IDE/auth checks.

Usage:
  python3 -W error -B scripts/verify-l1-dogfood.py --baseline tests/l1-dogfood-baseline.json
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

SCHEMA = "elysian-l1-dogfood/v1"
REQUIRED_COMPONENTS = (
    "antigravity_cli",
    "antigravity_ide",
    "zed_acp",
    "local_swarm",
    "cargo_toolchain",
    "verus_prover",
    "kani_verifier",
)
VALID_STATUSES = {"pass", "hardware-blocked", "env-blocked", "fail"}
FORBIDDEN_PREFIXES = ("/tmp", "/rpool", "/etc/nixos", "/boot", "/efi", "/var/lib/sbctl", "/dev/sdd")
REQUIRED_PREFIXES = {
    "work_dir": "/agents/elysian/host/work",
    "tmp_dir": "/agents/elysian/host/tmp",
    "cargo_target_dir": "/agents/elysian/host/cache",
    "vm_disk_dir": "/agents/elysian/vms",
}


def has_prefix_boundary(path: str, prefix: str) -> bool:
    return path == prefix or path.startswith(prefix + "/")


def validate_baseline(data: dict) -> list[str]:
    errors: list[str] = []
    if data.get("schema") != SCHEMA:
        errors.append(f"invalid schema: expected {SCHEMA!r}, got {data.get('schema')!r}")

    env = data.get("environment")
    if not isinstance(env, dict):
        errors.append("missing 'environment' object")
    else:
        for key, req in REQUIRED_PREFIXES.items():
            val = env.get(key)
            if not isinstance(val, str) or not val:
                errors.append(f"environment.{key} must be a non-empty string")
                continue
            if ".." in val.split("/"):
                errors.append(f"environment.{key} contains traversal: {val}")
            for bad in FORBIDDEN_PREFIXES:
                if has_prefix_boundary(val, bad):
                    errors.append(f"environment.{key} uses forbidden host prefix {bad}: {val}")
            if not has_prefix_boundary(val, req):
                errors.append(f"environment.{key} must sit under {req}: {val}")
        if env.get("host_secrets_mounted") is not False:
            errors.append("environment.host_secrets_mounted must be false")

    comps = data.get("components")
    if not isinstance(comps, dict):
        errors.append("missing 'components' object")
        return errors

    for name in REQUIRED_COMPONENTS:
        entry = comps.get(name)
        if not isinstance(entry, dict):
            errors.append(f"missing component entry: {name}")
            continue
        status = entry.get("status")
        if status not in VALID_STATUSES:
            errors.append(f"{name}: invalid status {status!r}")
        if status in {"hardware-blocked", "env-blocked"}:
            reason = entry.get("reason")
            if not isinstance(reason, str) or not reason.strip():
                errors.append(f"{name}: {status} requires non-empty reason")
        if status == "pass" and entry.get("requires_l1_user_session") is True:
            if not entry.get("l1_session_verified"):
                errors.append(f"{name}: cannot mark pass without l1_session_verified=true")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--baseline",
        type=Path,
        default=Path("tests/l1-dogfood-baseline.json"),
    )
    args = parser.parse_args(argv)
    data = json.loads(args.baseline.read_text(encoding="utf-8"))
    errors = validate_baseline(data)
    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1
    counts: dict[str, int] = {}
    for entry in data["components"].values():
        st = entry["status"]
        counts[st] = counts.get(st, 0) + 1
    summary = ", ".join(f"{k}={counts[k]}" for k in sorted(counts))
    print(f"verify-l1-dogfood: OK ({len(data['components'])} components: {summary})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
