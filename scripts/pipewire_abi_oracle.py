#!/usr/bin/env python3
"""Bidirectional differential ABI/protocol oracle for Elysia's drop-in PipeWire,
JACK, PulseAudio, and ALSA layers (DAB-1697, M38.4; DAB-3462, M54.3).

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
    "SpaFraction": 8,
    "SpaRectangle": 8,
    "SpaChunk": 16,
    "SpaData": 40,
    "SpaBuffer": 24,
    "PwBuffer": 32,
}

EXPECTED_JACK_LAYOUTS_LP64 = {
    "JackMidiEvent": 24,
}

EXPECTED_SONAMES = {
    "pipewire": "libpipewire-0.3.so.0",
    "jack": "libjack.so.0",
    "pulse": "libpulse.so.0",
    "alsa": "libasound.so.2",
}

EXPECTED_PW_EXPORT_COUNT = 44
EXPECTED_JACK_EXPORT_COUNT = 20

EXPORT_RE = re.compile(r'pub\s+(?:unsafe\s+)?extern\s+"C"\s+fn\s+([a-zA-Z0-9_]+)\s*\(')
NM_DEFINED_RE = re.compile(r"^[0-9a-fA-F]+\s+([TtWwDRB])\s+([A-Za-z0-9_.@]+)$")


def _struct_check_re(names: dict[str, int]) -> re.Pattern[str]:
    alt = "|".join(re.escape(n) for n in names)
    return re.compile(rf"size_of::<({alt})>\(\),\s*(\d+)")


SPA_STRUCT_CHECK_RE = _struct_check_re(EXPECTED_SPA_LAYOUTS_LP64)
JACK_STRUCT_CHECK_RE = _struct_check_re(EXPECTED_JACK_LAYOUTS_LP64)


def extract_c_exports(src_path: Path, prefix: str) -> list[str]:
    text = src_path.read_text(encoding="utf-8")
    return sorted({m.group(1) for m in EXPORT_RE.finditer(text) if m.group(1).startswith(prefix)})


def _verify_layouts(
    test_file: Path, expected: dict[str, int], pattern: re.Pattern[str]
) -> dict[str, dict[str, object]]:
    text = test_file.read_text(encoding="utf-8")
    found: dict[str, int] = {}
    for m in pattern.finditer(text):
        found[m.group(1)] = int(m.group(2))
    out: dict[str, dict[str, object]] = {}
    for name, exp_bytes in expected.items():
        actual = found.get(name)
        out[name] = {
            "expected_bytes": exp_bytes,
            "asserted_bytes": actual,
            "match": actual == exp_bytes,
        }
    return out


def verify_spa_layouts(root: Path) -> dict[str, dict[str, object]]:
    test_file = (
        root / "crates" / "audio" / "elysian-libpipewire-abi" / "tests" / "libpipewire_abi_tests.rs"
    )
    return _verify_layouts(test_file, EXPECTED_SPA_LAYOUTS_LP64, SPA_STRUCT_CHECK_RE)


def verify_jack_layouts(root: Path) -> dict[str, dict[str, object]]:
    test_file = (
        root / "crates" / "audio" / "elysian-libjack-abi" / "tests" / "libjack_abi_tests.rs"
    )
    return _verify_layouts(test_file, EXPECTED_JACK_LAYOUTS_LP64, JACK_STRUCT_CHECK_RE)


def parse_nm_defined_symbols(nm_output: str, prefix: str) -> list[str]:
    symbols: set[str] = set()
    for line in nm_output.splitlines():
        m = NM_DEFINED_RE.match(line.strip())
        if not m:
            continue
        raw_name = m.group(2).split("@@", 1)[0].split("@", 1)[0]
        if raw_name.startswith(prefix):
            symbols.add(raw_name)
    return sorted(symbols)


def diff_symbol_sets(expected: list[str], actual: list[str]) -> dict[str, object]:
    exp_set = set(expected)
    act_set = set(actual)
    return {
        "expected_count": len(exp_set),
        "actual_count": len(act_set),
        "missing_from_actual": sorted(exp_set - act_set),
        "extra_in_actual": sorted(act_set - exp_set),
        "match": exp_set.issubset(act_set),
    }


def extract_elf_defined_symbols(so_path: Path, prefix: str) -> tuple[list[str], str | None]:
    try:
        proc = subprocess.run(
            ["nm", "-D", "--defined-only", str(so_path)],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
    except FileNotFoundError:
        return [], "[env-blocked] nm not found on PATH"
    except subprocess.TimeoutExpired:
        return [], f"[env-blocked] nm timed out reading {so_path}"
    if proc.returncode != 0:
        return [], f"nm failed on {so_path}: {proc.stderr.strip()}"
    return parse_nm_defined_symbols(proc.stdout, prefix), None


def probe_upstream_library(
    lib_key: str, expected_exports: list[str] | None = None
) -> dict[str, object]:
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
    prefix = {"pipewire": "pw_", "jack": "jack_", "pulse": "pa_", "alsa": "snd_"}[lib_key]
    symbols, err = extract_elf_defined_symbols(Path(found), prefix)
    out: dict[str, object] = {
        "soname": soname,
        "status": "present" if err is None else "env-blocked",
        "path": found,
        "exports_sampled": len(symbols),
    }
    if err is not None:
        out["reason"] = err
    elif expected_exports is not None:
        out["symbol_diff"] = diff_symbol_sets(expected_exports, symbols)
    return out


def check_crate_parity_contracts(root: Path) -> dict[str, dict[str, object]]:
    audio_dir = root / "crates" / "audio"
    checks = {
        "elysian-pipewire-proto": audio_dir / "elysian-pipewire-proto" / "src" / "lib.rs",
        "elysian-pw-pulse": audio_dir / "elysian-pw-pulse" / "src" / "framing.rs",
        "elysian-pw-alsa": audio_dir / "elysian-pw-alsa" / "src" / "pcm.rs",
        "elysian-pw-cli": audio_dir / "elysian-pw-cli" / "src" / "lib.rs",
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
    audio_dir = root / "crates" / "audio"
    pw_exports = extract_c_exports(audio_dir / "elysian-libpipewire-abi" / "src" / "ffi.rs", "pw_")
    jack_exports = extract_c_exports(audio_dir / "elysian-libjack-abi" / "src" / "ffi.rs", "jack_")
    spa_layouts = verify_spa_layouts(root)
    jack_layouts = verify_jack_layouts(root)
    parity = check_crate_parity_contracts(root)
    expected_by_key = {"pipewire": pw_exports, "jack": jack_exports}
    upstream = {
        k: probe_upstream_library(k, expected_by_key.get(k))
        for k in ("pipewire", "jack", "pulse", "alsa")
    }

    return {
        "schema": "elysian-pipewire-abi-oracle/v2",
        "ticket": "DAB-3462",
        "milestone": "M54.3",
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
        "jack_struct_layouts_lp64": jack_layouts,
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
    for key in ("spa_struct_layouts_lp64", "jack_struct_layouts_lp64"):
        layouts = report[key]
        assert isinstance(layouts, dict)
        for name, info in layouts.items():
            if not info.get("match"):
                errs.append(f"layout mismatch in {key} for {name}: {info}")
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
    if "jack_struct_layouts_lp64" in baseline and (
        report["jack_struct_layouts_lp64"] != baseline["jack_struct_layouts_lp64"]
    ):
        errs.append("JACK struct layout drift vs baseline")
    return errs


def compare_candidate_so(spec: str, report: dict[str, object]) -> tuple[str, dict[str, object]] | str:
    if "=" not in spec:
        return f"invalid --compare-so spec '{spec}', expected <pipewire|jack>=<path>"
    lib_key, path_str = spec.split("=", 1)
    if lib_key not in ("pipewire", "jack"):
        return f"unsupported --compare-so target '{lib_key}', expected pipewire or jack"
    so_path = Path(path_str)
    if not so_path.is_file():
        return f"shared library not found: {so_path}"
    prefix = "pw_" if lib_key == "pipewire" else "jack_"
    exp_key = "pipewire_exports" if lib_key == "pipewire" else "jack_exports"
    actual, err = extract_elf_defined_symbols(so_path, prefix)
    if err is not None:
        return err
    expected = report[exp_key]["symbols"]  # type: ignore[index]
    return (lib_key, diff_symbol_sets(expected, actual))


def run_self_test(root: Path) -> int:
    report = build_report(root)
    errs = validate_report(report)
    if errs:
        for e in errs:
            print(f"ERROR: {e}", file=sys.stderr)
        return 1

    # Negative checks: missing pw_* export, jack_* export, SPA layout, JACK layout.
    degraded_pw = json.loads(json.dumps(report))
    degraded_pw["pipewire_exports"]["symbols"].pop()
    degraded_pw["pipewire_exports"]["count"] -= 1
    if not compare_baseline(degraded_pw, report):
        print("ERROR: baseline comparator failed to detect missing pw_* export", file=sys.stderr)
        return 1

    degraded_jk = json.loads(json.dumps(report))
    degraded_jk["jack_exports"]["symbols"].pop()
    degraded_jk["jack_exports"]["count"] -= 1
    if not compare_baseline(degraded_jk, report):
        print("ERROR: baseline comparator failed to detect missing jack_* export", file=sys.stderr)
        return 1

    degraded_spa = json.loads(json.dumps(report))
    degraded_spa["spa_struct_layouts_lp64"]["SpaBuffer"]["asserted_bytes"] = 99
    if not compare_baseline(degraded_spa, report):
        print("ERROR: baseline comparator failed to detect SPA layout drift", file=sys.stderr)
        return 1

    degraded_jack_layout = json.loads(json.dumps(report))
    degraded_jack_layout["jack_struct_layouts_lp64"]["JackMidiEvent"]["asserted_bytes"] = 99
    if not compare_baseline(degraded_jack_layout, report):
        print("ERROR: baseline comparator failed to detect JACK layout drift", file=sys.stderr)
        return 1

    # nm -D parsing and symbol-set diffing self-test.
    sample_nm = "\n".join(
        [
            "0000000000001000 T pw_init@@PIPEWIRE_0",
            "0000000000001020 W pw_deinit@PIPEWIRE_0",
            "                 U malloc",
            "0000000000001040 T other_sym",
        ]
    )
    parsed = parse_nm_defined_symbols(sample_nm, "pw_")
    if parsed != ["pw_deinit", "pw_init"]:
        print(f"ERROR: unexpected nm parse result: {parsed}", file=sys.stderr)
        return 1
    ok_diff = diff_symbol_sets(["pw_init", "pw_deinit"], parsed)
    if not ok_diff["match"] or ok_diff["missing_from_actual"]:
        print(f"ERROR: unexpected nm ok diff: {ok_diff}", file=sys.stderr)
        return 1
    bad_diff = diff_symbol_sets(["pw_init", "pw_missing"], parsed)
    if bad_diff["match"] or bad_diff["missing_from_actual"] != ["pw_missing"]:
        print(f"ERROR: nm diff failed to detect missing symbol: {bad_diff}", file=sys.stderr)
        return 1

    print(
        f"pipewire_abi_oracle: SELF_TEST_OK "
        f"(pw={report['pipewire_exports']['count']}, "
        f"jack={report['jack_exports']['count']}, "
        f"spa_layouts={len(EXPECTED_SPA_LAYOUTS_LP64)}/{len(EXPECTED_SPA_LAYOUTS_LP64)}, "
        f"jack_layouts={len(EXPECTED_JACK_LAYOUTS_LP64)}/{len(EXPECTED_JACK_LAYOUTS_LP64)}, "
        f"parity=4/4, nm_diff=OK)"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Elysia PipeWire ABI differential oracle")
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--write-baseline", type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument(
        "--compare-so",
        action="append",
        default=[],
        help="Compare nm -D exports of <pipewire|jack>=<path/to/lib.so> against Rust ABI exports",
    )
    args = parser.parse_args()

    if args.self_test:
        return run_self_test(args.root)

    report = build_report(args.root)
    errs = validate_report(report)
    if args.baseline:
        baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
        errs.extend(compare_baseline(report, baseline))
    for spec in args.compare_so:
        res = compare_candidate_so(spec, report)
        if isinstance(res, str):
            errs.append(res)
            continue
        lib_key, diff = res
        report.setdefault("candidate_so_diffs", {})[lib_key] = diff  # type: ignore[index]
        if not diff["match"]:
            errs.append(
                f"nm -D symbol mismatch for {lib_key}: missing={diff['missing_from_actual']}"
            )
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
        f"spa_layouts={len(EXPECTED_SPA_LAYOUTS_LP64)}/{len(EXPECTED_SPA_LAYOUTS_LP64)}, "
        f"jack_layouts={len(EXPECTED_JACK_LAYOUTS_LP64)}/{len(EXPECTED_JACK_LAYOUTS_LP64)}, "
        f"parity=4/4)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
