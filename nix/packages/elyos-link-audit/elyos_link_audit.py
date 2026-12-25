#!/usr/bin/env python3
"""ElyOS closure link audit (`DAB-781`).

Walks a Nix closure (`nix path-info -r` / `nix-store -qR`), parses every ELF
executable and shared object with a pure-stdlib ELF reader, and classifies it
as ElyLD-linked when its `.comment` section carries the `Linker: ElyLD`
identity string that ElyLD writes into every output.

Emits a JSON report (schema `elyos-link-audit/v1`) plus a short summary and
can enforce two gates:

- `--require-all-elyld`: every ELF outside the allowlisted bootstrap seed
  must be ElyLD-linked (used for `selfhostCore`).
- `--max-non-elyld N` / `--cap-file`: shrink-only ceiling on the number of
  non-ElyLD ELF files (used for desktop and LiveUSB closures).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any, Iterable, Sequence

SCHEMA = "elyos-link-audit/v1"
ELF_MAGIC = b"\x7fELF"
ET_EXEC = 2
ET_DYN = 3
ELYLD_RE = re.compile(rb"Linker: ElyLD\b")
MAX_COMMENT_BYTES = 64 * 1024

# Store-path name patterns produced by nixpkgs' stdenv bootstrap stages or
# fetched as prebuilt seeds. These are the explicit, documented exceptions:
# the bootstrap seed is not replaced, and the C runtime it builds (glibc,
# libgcc/libstdc++) is what every final-stage package links against.
DEFAULT_SEED_PATTERNS: tuple[str, ...] = (
    r"^bootstrap-tools$",
    r"^bootstrap-stage\d+-",
    r"^glibc-\d",
    r"^gcc-\d+\.\d+\.\d+-lib$",
    r"^gcc-\d+\.\d+\.\d+-libgcc$",
    r"^libgcc-\d",
    r"^xgcc-\d",
    r"^rustc-bootstrap-",
    r"^cargo-bootstrap-",
)


def store_name(path: str) -> str:
    """Return the `<name>` part of `/nix/store/<hash>-<name>`."""
    base = os.path.basename(path.rstrip("/"))
    return base.split("-", 1)[1] if "-" in base else base


def is_seed(path: str, patterns: Sequence[re.Pattern[str]]) -> bool:
    name = store_name(path)
    return any(p.search(name) for p in patterns)


def read_elf_comment(data: bytes) -> tuple[int, bytes] | None:
    """Parse an ELF image and return `(e_type, .comment bytes)`.

    Returns `None` when `data` is not a well-formed ELF file. Missing
    `.comment` yields empty bytes. Supports ELF32/ELF64 in either byte order.
    """
    if len(data) < 52 or data[:4] != ELF_MAGIC:
        return None
    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return None
    end = "<" if ei_data == 1 else ">"
    try:
        if ei_class == 2:
            if len(data) < 64:
                return None
            (e_type,) = struct.unpack_from(end + "H", data, 16)
            (e_shoff,) = struct.unpack_from(end + "Q", data, 40)
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(end + "HHH", data, 58)
        else:
            (e_type,) = struct.unpack_from(end + "H", data, 16)
            (e_shoff,) = struct.unpack_from(end + "I", data, 32)
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(end + "HHH", data, 46)
    except struct.error:
        return None
    if e_shoff == 0 or e_shnum == 0 or e_shstrndx >= e_shnum:
        return e_type, b""
    if e_shoff + e_shnum * e_shentsize > len(data):
        return None

    def section(idx: int) -> tuple[int, int, int]:
        off = e_shoff + idx * e_shentsize
        if ei_class == 2:
            sh_name, _t, _f, _a, sh_offset, sh_size = struct.unpack_from(end + "IIQQQQ", data, off)
        else:
            sh_name, _t, _f, _a, sh_offset, sh_size = struct.unpack_from(end + "IIIIII", data, off)
        return sh_name, sh_offset, sh_size

    _n, str_off, str_size = section(e_shstrndx)
    if str_off + str_size > len(data):
        return None
    strtab = data[str_off : str_off + str_size]
    for i in range(e_shnum):
        sh_name, sh_offset, sh_size = section(i)
        if sh_name >= len(strtab):
            continue
        nul = strtab.find(b"\x00", sh_name)
        name = strtab[sh_name : nul if nul >= 0 else len(strtab)]
        if name == b".comment":
            size = min(sh_size, MAX_COMMENT_BYTES)
            if sh_offset + size > len(data):
                return None
            return e_type, data[sh_offset : sh_offset + size]
    return e_type, b""


def classify_file(path: Path) -> dict[str, Any] | None:
    """Classify one file; returns `None` for non-ELF or non-linked ELF objects."""
    try:
        with path.open("rb") as fh:
            head = fh.read(4)
            if head != ELF_MAGIC:
                return None
            data = head + fh.read()
    except OSError:
        return None
    parsed = read_elf_comment(data)
    if parsed is None:
        return None
    e_type, comment = parsed
    if e_type not in (ET_EXEC, ET_DYN):
        return None
    linkers = sorted(
        {m.group(0).decode() for m in re.finditer(rb"Linker: [^\x00]+", comment)}
    )
    return {
        "elyld": bool(ELYLD_RE.search(comment)),
        "linkers": linkers,
    }


def iter_files(root: Path) -> Iterable[Path]:
    if root.is_file() and not root.is_symlink():
        yield root
        return
    for dirpath, _dirs, files in os.walk(root, followlinks=False):
        for f in files:
            p = Path(dirpath) / f
            if not p.is_symlink():
                yield p


def closure_paths(roots: Sequence[str]) -> list[str]:
    out = subprocess.check_output(["nix-store", "-qR", *roots], text=True)
    return sorted({line.strip() for line in out.splitlines() if line.strip()})


def audit(
    store_paths: Sequence[str],
    seed_patterns: Sequence[str],
    seed_paths: Sequence[str] = (),
) -> dict[str, Any]:
    pats = [re.compile(p) for p in seed_patterns]
    seed_set = set(seed_paths)
    packages: dict[str, dict[str, Any]] = {}
    non_elyld_files: list[str] = []
    totals = {"elf": 0, "elyld": 0, "non_elyld": 0, "seed_elf": 0}
    for sp in store_paths:
        seed = sp in seed_set or is_seed(sp, pats)
        pkg = {"elf": 0, "elyld": 0, "non_elyld": 0, "seed": seed}
        for f in iter_files(Path(sp)):
            info = classify_file(f)
            if info is None:
                continue
            pkg["elf"] += 1
            totals["elf"] += 1
            if seed:
                totals["seed_elf"] += 1
                continue
            if info["elyld"]:
                pkg["elyld"] += 1
                totals["elyld"] += 1
            else:
                pkg["non_elyld"] += 1
                totals["non_elyld"] += 1
                non_elyld_files.append(str(f))
        if pkg["elf"]:
            packages[store_name(sp)] = pkg
    audited = totals["elyld"] + totals["non_elyld"]
    coverage = (100.0 * totals["elyld"] / audited) if audited else 100.0
    return {
        "schema": SCHEMA,
        "store_paths": len(store_paths),
        "totals": totals,
        "elyld_coverage_percent": round(coverage, 3),
        "seed_patterns": list(seed_patterns),
        "seed_paths": sorted(seed_set),
        "packages": dict(sorted(packages.items())),
        "non_elyld_files": sorted(non_elyld_files),
    }


def check_gates(report: dict[str, Any], *, require_all: bool, max_non_elyld: int | None) -> list[str]:
    errs: list[str] = []
    n = report["totals"]["non_elyld"]
    if require_all and n:
        errs.append(f"{n} non-ElyLD ELF file(s) outside the bootstrap seed")
    if max_non_elyld is not None and n > max_non_elyld:
        errs.append(f"non-ElyLD ELF count {n} exceeds shrink-only cap {max_non_elyld}")
    if report["totals"]["elf"] - report["totals"]["seed_elf"] == 0 and require_all:
        errs.append("no auditable ELF files found (empty closure?)")
    return errs


def summary_text(name: str, report: dict[str, Any]) -> str:
    t = report["totals"]
    return (
        f"{name}: elf={t['elf']} elyld={t['elyld']} non_elyld={t['non_elyld']} "
        f"seed={t['seed_elf']} coverage={report['elyld_coverage_percent']}%"
    )


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("roots", nargs="*", help="Store paths (closure roots) to audit")
    ap.add_argument("--name", default="closure")
    ap.add_argument("--report", help="Read an existing JSON report instead of walking a closure")
    ap.add_argument("--json-out", help="Write JSON report here")
    ap.add_argument("--no-closure", action="store_true", help="Audit only the given paths, not their closure")
    ap.add_argument("--seed-pattern", action="append", default=None)
    ap.add_argument(
        "--seed-root",
        action="append",
        default=[],
        help="Store path whose whole closure is the bootstrap seed (e.g. stdenv.cc.libc)",
    )
    ap.add_argument("--require-all-elyld", action="store_true")
    ap.add_argument("--max-non-elyld", type=int, default=None)
    ap.add_argument("--cap-file", help="JSON file mapping report names to shrink-only non-ElyLD caps")
    ap.add_argument(
        "--baseline-cap-file",
        help="Cap file from the base branch; any cap larger than its baseline fails (shrink-only)",
    )
    ap.add_argument("--drv-path", help="Record the audited derivation path in the report")
    ap.add_argument(
        "--expect-drv-path",
        help="Fail unless the report was generated for exactly this derivation (freshness gate)",
    )
    ap.add_argument(
        "--compact",
        action="store_true",
        help="Omit fully ElyLD/seed packages and the per-file list from the written report",
    )
    return ap


def compact_report(report: dict[str, Any]) -> dict[str, Any]:
    out = dict(report)
    out["packages"] = {k: v for k, v in report.get("packages", {}).items() if v.get("non_elyld")}
    out["non_elyld_files_count"] = len(report.get("non_elyld_files", []))
    out["non_elyld_files"] = report.get("non_elyld_files", [])[:50]
    return out


def check_shrink_only(caps: dict[str, Any], baseline: dict[str, Any]) -> list[str]:
    errs = []
    for name, cap in caps.items():
        if name in baseline and int(cap) > int(baseline[name]):
            errs.append(f"cap for {name} grew from {baseline[name]} to {cap} (shrink-only)")
    return errs


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.report:
        report = json.loads(Path(args.report).read_text(encoding="utf-8"))
        if report.get("schema") != SCHEMA:
            print(f"error: unexpected schema {report.get('schema')!r}", file=sys.stderr)
            return 2
    else:
        if not args.roots:
            print("error: no roots given", file=sys.stderr)
            return 2
        paths = list(args.roots) if args.no_closure else closure_paths(args.roots)
        seed_paths = closure_paths(args.seed_root) if args.seed_root else []
        report = audit(paths, args.seed_pattern or list(DEFAULT_SEED_PATTERNS), seed_paths)
        report["name"] = args.name
        if args.drv_path:
            report["drv_path"] = args.drv_path
    if args.json_out:
        written = compact_report(report) if args.compact else report
        Path(args.json_out).write_text(json.dumps(written, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    errs: list[str] = []
    if args.expect_drv_path and report.get("drv_path") != args.expect_drv_path:
        errs.append(
            f"stale report: generated for {report.get('drv_path')!r}, current is {args.expect_drv_path!r}"
        )
    cap = args.max_non_elyld
    if args.cap_file:
        caps = json.loads(Path(args.cap_file).read_text(encoding="utf-8"))
        if args.name in caps:
            cap = int(caps[args.name]) if cap is None else min(cap, int(caps[args.name]))
        if args.baseline_cap_file and Path(args.baseline_cap_file).is_file():
            baseline = json.loads(Path(args.baseline_cap_file).read_text(encoding="utf-8"))
            errs.extend(check_shrink_only(caps, baseline))
    print(summary_text(args.name, report))
    errs.extend(check_gates(report, require_all=args.require_all_elyld, max_non_elyld=cap))
    for e in errs:
        print(f"FAIL {args.name}: {e}", file=sys.stderr)
    for f in report.get("non_elyld_files", [])[:20] if errs else []:
        print(f"  non-ElyLD: {f}", file=sys.stderr)
    return 1 if errs else 0


if __name__ == "__main__":
    raise SystemExit(main())
