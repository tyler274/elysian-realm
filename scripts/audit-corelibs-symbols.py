#!/usr/bin/env python3
"""Symbol-demand parity auditor for M67.4 core library drop-ins (DAB-3673).

Covers: libxml2.so.16, libexpat.so.1, libdbus-1.so.3, libblkid.so.1,
libuuid.so.1, and libmount.so.1.

Supports both offline JSON fixtures (--json-input) and read-only ELF
inspection via readelf/nm (--elf, shell=False). Pure Python 3 stdlib.

License: MIT OR Apache-2.0
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

SCHEMA_VERSION = "elysian-corelibs-symbol-audit/v1"
MAX_SYMBOLS_PER_LIB = 100_000
MAX_CONSUMERS_PER_LIB = 10_000
SUBPROC_TIMEOUT_SECS = 30

CORELIBS_TARGETS: dict[str, dict[str, Any]] = {
    "libxml2.so.16": {
        "family": "xml",
        "port": "quick-xml / roxmltree (C-ABI shim)",
        "symbol_prefixes": ("xml", "html", "xpath", "xslt"),
        "version_prefixes": ("LIBXML2_",),
    },
    "libexpat.so.1": {
        "family": "xml",
        "port": "quick-xml (C-ABI shim)",
        "symbol_prefixes": ("XML_",),
        "version_prefixes": ("EXPAT_",),
    },
    "libdbus-1.so.3": {
        "family": "dbus",
        "port": "zbus / dbus-broker",
        "symbol_prefixes": ("dbus_",),
        "version_prefixes": ("LIBDBUS_1_3",),
    },
    "libblkid.so.1": {
        "family": "util-linux",
        "port": "util-linux pure-Rust blkid shim",
        "symbol_prefixes": ("blkid_",),
        "version_prefixes": ("BLKID_",),
    },
    "libuuid.so.1": {
        "family": "util-linux",
        "port": "uuid crate (C-ABI shim)",
        "symbol_prefixes": ("uuid_",),
        "version_prefixes": ("UUID_",),
    },
    "libmount.so.1": {
        "family": "util-linux",
        "port": "util-linux pure-Rust mount shim",
        "symbol_prefixes": ("mnt_",),
        "version_prefixes": ("MOUNT_",),
    },
}

_SYMBOL_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_@.-]{0,255}$")
_NEEDED_RE = re.compile(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]")
_NM_UND_RE = re.compile(r"^\s*U\s+([A-Za-z_][A-Za-z0-9_@.-]*)\s*$")


def _validate_symbol_list(values: Any, label: str) -> list[str]:
    if not isinstance(values, list):
        raise ValueError(f"{label} must be a list of symbol strings")
    if len(values) > MAX_SYMBOLS_PER_LIB:
        raise ValueError(f"{label} exceeds MAX_SYMBOLS_PER_LIB ({MAX_SYMBOLS_PER_LIB})")
    out: list[str] = []
    for item in values:
        if not isinstance(item, str) or not _SYMBOL_RE.match(item):
            raise ValueError(f"invalid symbol name in {label}: {item!r}")
        out.append(item)
    return sorted(set(out))


def _validate_consumer_list(values: Any, label: str) -> list[str]:
    if not isinstance(values, list):
        raise ValueError(f"{label} must be a list of consumer strings")
    if len(values) > MAX_CONSUMERS_PER_LIB:
        raise ValueError(f"{label} exceeds MAX_CONSUMERS_PER_LIB ({MAX_CONSUMERS_PER_LIB})")
    out: list[str] = []
    for item in values:
        if not isinstance(item, str) or not item or any(ord(c) < 0x20 or ord(c) == 0x7F for c in item):
            raise ValueError(f"invalid consumer entry in {label}: {item!r}")
        out.append(item)
    return sorted(set(out))


def classify_symbol_soname(symbol: str) -> str | None:
    """Classify a symbol (with optional @VERSION suffix) to a tracked SONAME."""
    base, sep, ver = symbol.partition("@")
    ver_clean = ver.lstrip("@")
    if sep and ver_clean:
        for soname, meta in CORELIBS_TARGETS.items():
            if any(ver_clean.startswith(vp) for vp in meta["version_prefixes"]):
                return soname
    for soname, meta in CORELIBS_TARGETS.items():
        if any(base.startswith(sp) for sp in meta["symbol_prefixes"]):
            return soname
    return None


def parse_readelf_needed(stdout: str) -> list[str]:
    """Extract tracked DT_NEEDED SONAMEs from `readelf -d -W` output."""
    found: set[str] = set()
    for line in stdout.splitlines():
        m = _NEEDED_RE.search(line)
        if m:
            soname = m.group(1).strip()
            if soname in CORELIBS_TARGETS:
                found.add(soname)
    return sorted(found)


def parse_nm_undefined(stdout: str) -> dict[str, list[str]]:
    """Extract undefined dynamic symbols bucketed by tracked SONAME."""
    buckets: dict[str, set[str]] = {s: set() for s in CORELIBS_TARGETS}
    for line in stdout.splitlines():
        m = _NM_UND_RE.match(line)
        if not m:
            continue
        sym = m.group(1)
        soname = classify_symbol_soname(sym)
        if soname is not None:
            buckets[soname].add(sym)
    return {k: sorted(v) for k, v in buckets.items() if v}


def _strip_ver(symbol: str) -> str:
    return symbol.partition("@")[0]


def evaluate_coverage(raw_libs: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute per-SONAME symbol coverage, missing symbols, and basis points."""
    by_soname: dict[str, dict[str, Any]] = {}
    for entry in raw_libs:
        if not isinstance(entry, dict):
            raise ValueError("each library entry must be an object")
        soname = entry.get("soname")
        if not isinstance(soname, str) or soname not in CORELIBS_TARGETS:
            raise ValueError(f"unsupported or missing soname: {soname!r}")
        if soname in by_soname:
            raise ValueError(f"duplicate soname entry: {soname}")
        provided = _validate_symbol_list(entry.get("provided", []), f"{soname}.provided")
        demanded = _validate_symbol_list(entry.get("demanded", []), f"{soname}.demanded")
        consumers = _validate_consumer_list(entry.get("consumers", []), f"{soname}.consumers")
        by_soname[soname] = {
            "provided": provided,
            "demanded": demanded,
            "consumers": consumers,
        }

    results: list[dict[str, Any]] = []
    total_demanded = 0
    total_covered = 0
    total_missing = 0

    for soname, meta in CORELIBS_TARGETS.items():
        data = by_soname.get(soname)
        if data is None:
            results.append(
                {
                    "soname": soname,
                    "family": meta["family"],
                    "port": meta["port"],
                    "status": "pending_live",
                    "provided_count": 0,
                    "demanded_count": 0,
                    "covered_count": 0,
                    "missing_count": 0,
                    "coverage_bps": 0,
                    "missing_symbols": [],
                    "consumers": [],
                }
            )
            continue

        provided_exact = set(data["provided"])
        provided_base = {_strip_ver(s) for s in provided_exact}
        demanded = data["demanded"]
        missing = [
            s
            for s in demanded
            if s not in provided_exact and _strip_ver(s) not in provided_base
        ]
        covered = len(demanded) - len(missing)
        coverage_bps = 10_000 if not demanded else (covered * 10_000) // len(demanded)
        status = "complete" if not missing else "partial"
        total_demanded += len(demanded)
        total_covered += covered
        total_missing += len(missing)

        results.append(
            {
                "soname": soname,
                "family": meta["family"],
                "port": meta["port"],
                "status": status,
                "provided_count": len(data["provided"]),
                "demanded_count": len(demanded),
                "covered_count": covered,
                "missing_count": len(missing),
                "coverage_bps": coverage_bps,
                "missing_symbols": missing,
                "consumers": data["consumers"],
            }
        )

    overall_bps = (
        10_000
        if (total_demanded == 0 and any(r["status"] != "pending_live" for r in results))
        else (0 if total_demanded == 0 else (total_covered * 10_000) // total_demanded)
    )
    return {
        "schema": SCHEMA_VERSION,
        "ticket": "DAB-3673",
        "milestone": "M67.4",
        "total_libraries": len(CORELIBS_TARGETS),
        "total_demanded": total_demanded,
        "total_covered": total_covered,
        "total_missing": total_missing,
        "overall_coverage_bps": overall_bps,
        "libraries": results,
    }


def load_json_fixture(path: Path) -> dict[str, Any]:
    """Load and validate an offline JSON symbol-demand fixture."""
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("fixture root must be a JSON object")
    libs = payload.get("libraries")
    if not isinstance(libs, list):
        raise ValueError("fixture must contain a 'libraries' list")
    return evaluate_coverage(libs)


def inspect_elf_paths(elf_paths: list[Path]) -> dict[str, Any]:
    """Inspect ELF binaries read-only using readelf and nm (shell=False)."""
    demanded: dict[str, set[str]] = {s: set() for s in CORELIBS_TARGETS}
    consumers: dict[str, set[str]] = {s: set() for s in CORELIBS_TARGETS}

    for path in elf_paths:
        text_path = str(path)
        if not text_path or any(ord(c) < 0x20 or ord(c) == 0x7F for c in text_path):
            raise ValueError(f"invalid ELF path: {text_path!r}")
        re_proc = subprocess.run(
            ["readelf", "-d", "-W", text_path],
            capture_output=True,
            text=True,
            timeout=SUBPROC_TIMEOUT_SECS,
            check=False,
        )
        if re_proc.returncode != 0:
            raise RuntimeError(f"readelf failed for {text_path} (rc={re_proc.returncode})")
        needed = set(parse_readelf_needed(re_proc.stdout))
        for s in needed:
            consumers[s].add(text_path)

        nm_proc = subprocess.run(
            ["nm", "-D", "-u", "--with-symbol-versions", text_path],
            capture_output=True,
            text=True,
            timeout=SUBPROC_TIMEOUT_SECS,
            check=False,
        )
        if nm_proc.returncode != 0:
            raise RuntimeError(f"nm failed for {text_path} (rc={nm_proc.returncode})")
        und = parse_nm_undefined(nm_proc.stdout)
        for s, syms in und.items():
            if not needed or s in needed:
                demanded[s].update(syms)
                consumers[s].add(text_path)

    raw_libs = [
        {
            "soname": s,
            "provided": [],
            "demanded": sorted(demanded[s]),
            "consumers": sorted(consumers[s]),
        }
        for s in CORELIBS_TARGETS
        if demanded[s] or consumers[s]
    ]
    return evaluate_coverage(raw_libs)


def render_markdown(report: dict[str, Any]) -> str:
    """Render report as a deterministic Markdown summary table."""
    lines = [
        "# M67.4 Core Libraries Symbol-Demand Audit (`DAB-3673`)",
        "",
        "| SONAME | Family | Status | Demanded | Covered | Missing | Coverage (bps) |",
        "| --- | --- | --- | ---: | ---: | ---: | ---: |",
    ]
    for lib_row in report["libraries"]:
        lines.append(
            f"| `{lib_row['soname']}` | {lib_row['family']} | {lib_row['status']} "
            f"| {lib_row['demanded_count']} | {lib_row['covered_count']} "
            f"| {lib_row['missing_count']} | {lib_row['coverage_bps']} |"
        )
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Audit M67.4 core library symbol demand.")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--json-input", type=Path, help="Offline JSON fixture path.")
    src.add_argument("--elf", type=Path, nargs="+", help="Read-only ELF paths to inspect.")
    ap.add_argument("--format", choices=("json", "markdown"), default="json")
    ap.add_argument("--output", type=Path, help="Optional output file path.")
    ap.add_argument(
        "--fail-on-missing",
        action="store_true",
        help="Exit 1 if any demanded symbol is missing.",
    )
    args = ap.parse_args(argv)

    try:
        report = (
            load_json_fixture(args.json_input)
            if args.json_input is not None
            else inspect_elf_paths(args.elf)
        )
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as err:
        print(f"audit-corelibs-symbols: {err}", file=sys.stderr)
        return 2

    rendered = (
        json.dumps(report, indent=2) + "\n"
        if args.format == "json"
        else render_markdown(report)
    )
    if args.output is not None:
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)

    if args.fail_on_missing and report["total_missing"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
