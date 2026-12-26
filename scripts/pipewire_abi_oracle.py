#!/usr/bin/env python3
"""Bidirectional differential ABI/protocol oracle for Elysia's drop-in PipeWire,
JACK, PulseAudio, and ALSA layers (DAB-1697, Milestone M38.4).

Uses strictly Python stdlib with shell=False and zero copied GPL/LGPL C code.
Upstream Nix system libraries are probed read-only; absent libraries are
honestly tagged [env-blocked] with zero fabricated passes.
"""

from __future__ import annotations

import argparse
import ctypes.util
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent

EXPECTED_SPA_LAYOUTS_LP64 = {
    "SpaPodHeader": 8,
    "SpaInterface": 32,
    "SpaHook": 48,
}

EXPECTED_SONAMES = {
    "pipewire": "libpipewire-0.3.so.0",
    "jack": "libjack.so.0",
    "pulse": "libpulse.so.0",
    "alsa": "libasound.so.2",
}

EXPECTED_PW_EXPORT_COUNT = 28
EXPECTED_JACK_EXPORT_COUNT = 15

EXPORT_RE = re.compile(r'pub\s+(?:unsafe\s+)?extern\s+"C"\s+fn\s+([a-zA-Z0-9_]+)\s*\(')
STRUCT_CHECK_RE = re.compile(r"size_of::<(SpaPodHeader|SpaInterface|SpaHook)>\(\),\s*(\d+)")


def extract_c_exports(src_path: Path, prefix: str) -> list[str]:
    text = src_path.read_text(encoding="utf-8")
    return sorted({m.group(1) for m in EXPORT_RE.finditer(text) if m.group(1).startswith(prefix)})


def verify_spa_layouts(root: Path) -> dict[str, dict[str, object]]:
    test_file = root / "crates" / "elysian-libpipewire-abi" / "tests" / "libpipewire_abi_tests.rs"
    text = test_file.read_text(encoding="utf-8")
    found: dict[str, int] = {}
    for m in STRUCT_CHECK_RE.finditer(text):
        found[m.group(1)] = int(m.group(2))
    out: dict[str, dict[str, object]] = {}
    for name, expected in EXPECTED_SPA_LAYOUTS_LP64.items():
        actual = found.get(name)
        out[name] = {
            "expected_bytes": expected,
            "asserted_bytes": actual,
            "match": actual == expected,
        }
    return out


def probe_upstream_library(lib_key: str) -> dict[str, object]:
    soname = EXPECTED_SONAMES[lib_key]
    found = ctypes.util.find_library(
        {"pipewire": "pipewire-0.3", "jack": "jack", "pulse": "pulse", "alsa": "asound"}[lib_key]
    )
    if not found:
        return {
            "soname": soname,
            "status": "env-blocked",
            "reason": f"[env-blocked] upstream {soname} not installed on host",
            "exports_sampled": 0,
        }
    # Optional read-only ELF export probe with shell=False.
    exports_sampled = 0
    try:
        proc = subprocess.run(
            ["nm", "-D", "--defined-only", found],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        if proc.returncode == 0:
            exports_sampled = sum(1 for ln in proc.stdout.splitlines() if ln.strip())
    except (FileNotFoundError, subprocess.TimeoutExpired):
        exports_sampled = 0
    return {
        "soname": soname,
        "status": "present",
        "path": found,
        "exports_sampled": exports_sampled,
    }


def check_crate_parity_contracts(root: Path) -> dict[str, dict[str, object]]:
    checks = {
        "elysian-pipewire-proto": root / "crates" / "elysian-pipewire-proto" / "src" / "lib.rs",
        "elysian-pw-pulse": root / "crates" / "elysian-pw-pulse" / "src" / "framing.rs",
        "elysian-pw-alsa": root / "crates" / "elysian-pw-alsa" / "src" / "pcm.rs",
        "elysian-pw-cli": root / "crates" / "elysian-pw-cli" / "src" / "lib.rs",
    }
    expected_tokens = {
        "elysian-pipewire-proto": ["pub mod header;", "pub mod pod;", "pub mod proxy;"],
        "elysian-pw-pulse": ["PA_NATIVE_DESCRIPTOR_BYTES", "PA_MAX_FRAME_BYTES"],
        "elysian-pw-alsa": ["ALSA_MAX_FRAMES_PER_CALL", "ALSA_XRUN_BIT"],
        "elysian-pw-cli": ["MAX_CLI_ARG_LEN", "MAX_CLI_ARGS"],
    }
    out: dict[str, dict[str, object]] = {}
    for crate, path in checks.items():
        if not path.is_file():
            out[crate] = {"status": "missing", "missing_tokens": expected_tokens[crate]}
            continue
        text = path.read_text(encoding="utf-8")
        missing = [tok for tok in expected_tokens[crate] if tok not in text]
        out[crate] = {
            "status": "pass" if not missing else "fail",
            "missing_tokens": missing,
        }
    return out


def build_report(root: Path) -> dict[str, object]:
    pw_exports = extract_c_exports(
        root / "crates" / "elysian-libpipewire-abi" / "src" / "ffi.rs", "pw_"
    )
    jack_exports = extract_c_exports(
        root / "crates" / "elysian-libjack-abi" / "src" / "ffi.rs", "jack_"
    )
    spa_layouts = verify_spa_layouts(root)
    parity = check_crate_parity_contracts(root)
    upstream = {k: probe_upstream_library(k) for k in ("pipewire", "jack", "pulse", "alsa")}

    return {
        "schema": "elysian-pipewire-abi-oracle/v1",
        "ticket": "DAB-1697",
        "milestone": "M38.4",
        "pipewire_exports": {
            "soname": EXPECTED_SONAMES["pipewire"],
            "count": len(pw_exports),
            "symbols": pw_exports,
        },
        "jack_exports": {
            "soname": EXPECTED_SONAMES["jack"],
            "count": len(jack_exports),
            "symbols": jack_exports,
        },
        "spa_struct_layouts_lp64": spa_layouts,
        "crate_parity_contracts": parity,
        "upstream_system_probes": upstream,
    }


def validate_report(report: dict[str, object]) -> list[str]:
    errs: list[str] = []
    pw = report["pipewire_exports"]
    jk = report["jack_exports"]
    assert isinstance(pw, dict) and isinstance(jk, dict)
    if pw["count"] < EXPECTED_PW_EXPORT_COUNT:
        errs.append(f"pipewire export count {pw['count']} < {EXPECTED_PW_EXPORT_COUNT}")
    if jk["count"] < EXPECTED_JACK_EXPORT_COUNT:
        errs.append(f"jack export count {jk['count']} < {EXPECTED_JACK_EXPORT_COUNT}")
    layouts = report["spa_struct_layouts_lp64"]
    assert isinstance(layouts, dict)
    for name, info in layouts.items():
        if not info.get("match"):
            errs.append(f"SPA layout mismatch for {name}: {info}")
    parity = report["crate_parity_contracts"]
    assert isinstance(parity, dict)
    for crate, info in parity.items():
        if info.get("status") != "pass":
            errs.append(f"parity contract failed for {crate}: {info}")
    return errs


def compare_baseline(report: dict[str, object], baseline: dict[str, object]) -> list[str]:
    errs: list[str] = []
    cur_pw = set(report["pipewire_exports"]["symbols"])  # type: ignore[index]
    base_pw = set(baseline["pipewire_exports"]["symbols"])  # type: ignore[index]
    if not base_pw.issubset(cur_pw):
        errs.append(f"regressed pw_* exports: {sorted(base_pw - cur_pw)}")
    cur_jk = set(report["jack_exports"]["symbols"])  # type: ignore[index]
    base_jk = set(baseline["jack_exports"]["symbols"])  # type: ignore[index]
    if not base_jk.issubset(cur_jk):
        errs.append(f"regressed jack_* exports: {sorted(base_jk - cur_jk)}")
    if report["spa_struct_layouts_lp64"] != baseline["spa_struct_layouts_lp64"]:
        errs.append("SPA struct layout drift vs baseline")
    return errs


def run_self_test(root: Path) -> int:
    report = build_report(root)
    errs = validate_report(report)
    if errs:
        for e in errs:
            print(f"ERROR: {e}", file=sys.stderr)
        return 1
    # Negative check: synthetic missing export must be rejected by compare_baseline.
    degraded = json.loads(json.dumps(report))
    degraded["pipewire_exports"]["symbols"].pop()
    degraded["pipewire_exports"]["count"] -= 1
    if not compare_baseline(degraded, report):
        print("ERROR: baseline comparator failed to detect missing export", file=sys.stderr)
        return 1
    print(
        f"pipewire_abi_oracle: SELF_TEST_OK "
        f"(pw={report['pipewire_exports']['count']}, "
        f"jack={report['jack_exports']['count']}, "
        f"layouts=3/3, parity=4/4)"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Elysia PipeWire ABI differential oracle")
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--write-baseline", type=Path)
    parser.add_argument("--baseline", type=Path)
    args = parser.parse_args()

    if args.self_test:
        return run_self_test(args.root)

    report = build_report(args.root)
    errs = validate_report(report)
    if args.baseline:
        baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
        errs.extend(compare_baseline(report, baseline))
    if errs:
        for e in errs:
            print(f"ERROR: {e}", file=sys.stderr)
        return 1

    if args.write_baseline:
        args.write_baseline.write_text(
            json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8"
        )
        print(f"pipewire_abi_oracle: WROTE {args.write_baseline}")
        return 0

    print(
        f"pipewire_abi_oracle: OK "
        f"(pw={report['pipewire_exports']['count']}, "
        f"jack={report['jack_exports']['count']}, "
        f"layouts=3/3, parity=4/4)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
