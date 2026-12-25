#!/usr/bin/env python3
"""Graduated self-hosting gap oracle and ladder ratchet (`DAB-782`).

Parses serial output from an Elysia guest booted on `elysia-zfs` running each
self-hosting ladder step, emits a structured JSON report, and enforces a
monotonic ratchet against the checked-in `selfhost-ladder.json`: the number of
passing steps may only stay equal or increase.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Sequence

SCHEMA = "elyos-selfhost-ladder/v1"
LADDER_STEPS: tuple[str, ...] = (
    "cc_hello",
    "make_small",
    "cargo_offline",
    "nix_store_version",
    "nix_build_unsandboxed",
    "nix_build_sandboxed",
    "build_elymalloc",
    "build_elyld",
    "build_elysia_kernel",
)
STEP_LINE_RE = re.compile(r"^(PASS|FAIL)\s+([a-z0-9_]+)(?:\s*:\s*(.*))?$")
TRACE_RE = re.compile(r"(ENOSYS|Unsupported syscall|not implemented|panicked|SIGSEGV|SIGABRT|syscall[= ]+\w+)", re.IGNORECASE)


def parse_serial_ladder(serial_text: str) -> dict[str, Any]:
    """Parse `PASS`/`FAIL <step>[: detail]` markers and trace hints from serial."""
    results: dict[str, dict[str, Any]] = {
        step: {"status": "not_run", "detail": "", "trace_hints": []} for step in LADDER_STEPS
    }
    current: str | None = None
    for raw in serial_text.splitlines():
        line = raw.strip()
        m = STEP_LINE_RE.match(line)
        if m and m.group(2) in results:
            status, step, detail = m.group(1).lower(), m.group(2), (m.group(3) or "").strip()
            results[step] = {
                "status": status,
                "detail": detail,
                "trace_hints": [],
            }
            current = step if status == "fail" else None
            continue
        if current and TRACE_RE.search(line):
            hints = results[current]["trace_hints"]
            if len(hints) < 8:
                hints.append(line[:200])
    passed = [s for s in LADDER_STEPS if results[s]["status"] == "pass"]
    return {
        "schema": SCHEMA,
        "steps_total": len(LADDER_STEPS),
        "steps_passed": len(passed),
        "passed_steps": passed,
        "steps": results,
    }


def check_ratchet(current: dict[str, Any], baseline: dict[str, Any]) -> list[str]:
    """Fail if `steps_passed` regressed below the checked-in baseline."""
    errs: list[str] = []
    if current.get("schema") != SCHEMA:
        errs.append(f"unexpected current schema: {current.get('schema')!r}")
    if baseline.get("schema") != SCHEMA:
        errs.append(f"unexpected baseline schema: {baseline.get('schema')!r}")
    cur_n = int(current.get("steps_passed", -1))
    base_n = int(baseline.get("steps_passed", 0))
    if cur_n < base_n:
        errs.append(f"self-hosting ladder regressed: {cur_n} < baseline {base_n}")
    return errs


def build_guest_ladder_script() -> str:
    """Return a POSIX shell script intended to run inside Elysia on `elysia-zfs`."""
    return """#!/bin/sh
set -u
export HOME=/tmp
export TMPDIR=/tmp
mkdir -p /tmp/ladder
cd /tmp/ladder

run_step() {
  name="$1"
  shift
  if "$@" >/tmp/ladder/"$name".log 2>&1; then
    echo "PASS $name"
  else
    rc=$?
    echo "FAIL $name: rc=$rc"
    tail -n 10 /tmp/ladder/"$name".log 2>/dev/null || true
    if [ -r /proc/elysia_trace ]; then
      tail -n 8 /proc/elysia_trace 2>/dev/null || true
    fi
  fi
}

cat > hello.c <<'EOF'
#include <stdio.h>
int main(void) { puts("ELYOS_HELLO_OK"); return 0; }
EOF
run_step cc_hello sh -c 'cc -o hello hello.c && ./hello | grep -q ELYOS_HELLO_OK'

mkdir -p proj
cat > proj/Makefile <<'EOF'
all: app
app: main.c
	cc -o app main.c
EOF
cat > proj/main.c <<'EOF'
#include <stdio.h>
int main(void) { puts("ELYOS_MAKE_OK"); return 0; }
EOF
run_step make_small sh -c 'make -C proj && ./proj/app | grep -q ELYOS_MAKE_OK'

if [ -d /seed/tiny-crate ]; then
  run_step cargo_offline sh -c 'cargo build --offline --manifest-path /seed/tiny-crate/Cargo.toml'
else
  echo "FAIL cargo_offline: /seed/tiny-crate absent"
fi

run_step nix_store_version sh -c 'nix-store --version'

if [ -f /seed/trivial.nix ]; then
  run_step nix_build_unsandboxed sh -c 'nix build --offline --option sandbox false -f /seed/trivial.nix -o /tmp/ladder/out-unsb'
  run_step nix_build_sandboxed sh -c 'nix build --offline --option sandbox true -f /seed/trivial.nix -o /tmp/ladder/out-sb'
else
  echo "FAIL nix_build_unsandboxed: /seed/trivial.nix absent"
  echo "FAIL nix_build_sandboxed: /seed/trivial.nix absent"
fi

for pair in elymalloc:build_elymalloc elyld:build_elyld elysia:build_elysia_kernel; do
  repo="${pair%%:*}"
  step="${pair#*:}"
  if [ -d "/seed/${repo}" ]; then
    run_step "$step" sh -c "cargo build --offline --manifest-path /seed/${repo}/Cargo.toml"
  else
    echo "FAIL $step: /seed/${repo} absent"
  fi
done
echo "SELFHOST_LADDER_DONE"
"""


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_parse = sub.add_parser("parse", help="Parse serial log into a ladder JSON report")
    p_parse.add_argument("--serial", required=True)
    p_parse.add_argument("--json-out")
    p_parse.add_argument("--baseline")
    p_rat = sub.add_parser("ratchet", help="Verify a ladder JSON did not regress")
    p_rat.add_argument("--current", required=True)
    p_rat.add_argument("--baseline", required=True)
    sub.add_parser("emit-script", help="Print the guest-side ladder shell script")
    return ap


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "emit-script":
        sys.stdout.write(build_guest_ladder_script())
        return 0
    if args.cmd == "parse":
        text = Path(args.serial).read_text(encoding="utf-8", errors="replace")
        rep = parse_serial_ladder(text)
        if args.json_out:
            Path(args.json_out).write_text(json.dumps(rep, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"ladder: {rep['steps_passed']}/{rep['steps_total']} passing ({', '.join(rep['passed_steps']) or 'none'})")
        if args.baseline:
            base = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
            errs = check_ratchet(rep, base)
            for e in errs:
                print(f"FAIL: {e}", file=sys.stderr)
            return 1 if errs else 0
        return 0
    if args.cmd == "ratchet":
        cur = json.loads(Path(args.current).read_text(encoding="utf-8"))
        base = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
        errs = check_ratchet(cur, base)
        for e in errs:
            print(f"FAIL: {e}", file=sys.stderr)
        if not errs:
            print(f"ladder ratchet OK: {cur['steps_passed']}/{cur['steps_total']} (baseline {base['steps_passed']})")
        return 1 if errs else 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
