#!/usr/bin/env python3
"""Read-only NixOS C-library (.so) closure census and adopt-vs-build classifier.

Part of Milestone M67.1 (DAB-3670). Classifies .so-providing NixOS store paths
by referrer blast radius, NAR size, and adopt-and-extend Rust replacement
mapping. Supports both live read-only Nix closure queries (--system-path) and
offline JSON fixtures (--json-input).

License: MIT OR Apache-2.0
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Any, Sequence

SCHEMA_VERSION = "elysian-c-closure-census/v1"
STORE_PREFIX = "/nix/store/"
MAX_TOP = 10_000
MAX_SONAMES_PER_PKG = 256
NIX_TIMEOUT_SECS = 60

_STORE_PATH_RE = re.compile(r"^/nix/store/[a-z0-9]{32}-[A-Za-z0-9._+?=-]+$")
_STORE_NAME_RE = re.compile(r"^/nix/store/[a-z0-9]{32}-(.+)$")
_SO_NAME_RE = re.compile(r"\.so(\.[0-9A-Za-z_-]+)*$")

# Ordered prefix rules mapping ELF SONAME prefixes to adopt-and-extend Rust ports
# or in-tree clean-room crates.
RUST_PORT_REGISTRY: tuple[tuple[str, str, str, str], ...] = (
    (
        "libssl.so",
        "adopt-and-extend",
        "M67.3 (DAB-3672)",
        "rustls/rustls-openssl-compat (rustls-libssl), zebra-rs/rustyssl, RustCrypto",
    ),
    (
        "libcrypto.so",
        "adopt-and-extend",
        "M67.3 (DAB-3672)",
        "rustls/rustls-openssl-compat (rustls-libssl), zebra-rs/rustyssl, RustCrypto",
    ),
    (
        "libz.so",
        "adopt-and-extend",
        "M67.2 (DAB-3671)",
        "Trifecta Tech Foundation zlib-rs (libz-rs-sys-cdylib)",
    ),
    (
        "libbz2.so",
        "adopt-and-extend",
        "M67.2 (DAB-3671)",
        "Trifecta Tech Foundation libbzip2-rs",
    ),
    (
        "libzstd.so",
        "adopt-and-extend",
        "M67.2 (DAB-3671)",
        "ruzstd (C-ABI shim)",
    ),
    (
        "liblzma.so",
        "adopt-and-extend",
        "M67.2 (DAB-3671)",
        "lzma-rs (C-ABI shim)",
    ),
    (
        "libbrotli",
        "adopt-and-extend",
        "M67.2 (DAB-3671)",
        "rust-brotli (C-ABI shim)",
    ),
    (
        "libxml2.so",
        "adopt-and-extend",
        "M67.4 (DAB-3673)",
        "quick-xml / roxmltree (C-ABI shim)",
    ),
    (
        "libexpat.so",
        "adopt-and-extend",
        "M67.4 (DAB-3673)",
        "quick-xml (C-ABI shim)",
    ),
    (
        "libdbus-1.so",
        "adopt-and-extend",
        "M67.4 (DAB-3673)",
        "zbus",
    ),
    (
        "libblkid.so",
        "adopt-and-extend",
        "M67.4 (DAB-3673)",
        "util-linux pure-Rust shims (blkid/uuid/mount)",
    ),
    (
        "libuuid.so",
        "adopt-and-extend",
        "M67.4 (DAB-3673)",
        "uuid crate (C-ABI shim)",
    ),
    (
        "libmount.so",
        "adopt-and-extend",
        "M67.4 (DAB-3673)",
        "util-linux pure-Rust shims (blkid/uuid/mount)",
    ),
    (
        "libpam.so",
        "adopt-and-extend",
        "M67.4 (DAB-3673)",
        "sudo-rs + elysian-systemd-nss-pam",
    ),
    (
        "libfreetype.so",
        "adopt-and-extend",
        "M67.5 (DAB-3674)",
        "fontations (skrifa / read-fonts)",
    ),
    (
        "libfontconfig.so",
        "adopt-and-extend",
        "M67.5 (DAB-3674)",
        "fontations (skrifa / read-fonts)",
    ),
    (
        "libharfbuzz.so",
        "adopt-and-extend",
        "M67.5 (DAB-3674)",
        "harfrust",
    ),
    (
        "libdav1d.so",
        "adopt-and-extend",
        "M67.5 (DAB-3674)",
        "rav1d",
    ),
    (
        "libavif.so",
        "adopt-and-extend",
        "M67.5 (DAB-3674)",
        "rav1d",
    ),
    (
        "libjpeg.so",
        "adopt-and-extend",
        "M67.5 (DAB-3674)",
        "zune-jpeg",
    ),
    (
        "libpng",
        "adopt-and-extend",
        "M67.5 (DAB-3674)",
        "png crate (C-ABI shim)",
    ),
    (
        "libxkbcommon.so",
        "adopt-and-extend",
        "M67.5 (DAB-3674)",
        "elysian-wayland-core / xkbcommon-rs",
    ),
    (
        "libsystemd.so",
        "in-tree-build",
        "M55 (DAB-3662)",
        "elysian-libsystemd-abi",
    ),
    (
        "libpipewire-0.3.so",
        "in-tree-build",
        "M54 (DAB-3660)",
        "elysian-libpipewire-abi",
    ),
    (
        "libjack.so",
        "in-tree-build",
        "M54 (DAB-3660)",
        "elysian-libjack-abi",
    ),
    (
        "libwayland-client.so",
        "in-tree-build",
        "M66 (DAB-3666)",
        "elysian-wayland-core",
    ),
    (
        "libwayland-server.so",
        "in-tree-build",
        "M66 (DAB-3666)",
        "elysian-wayland-core",
    ),
)

_STRATEGY_PRIORITY = {
    "in-tree-build": 3,
    "adopt-and-extend": 2,
    "unmapped": 1,
}


def validate_cli_path(raw: str, *, label: str) -> str:
    """Validate a CLI file or system path against control bytes and traversal."""
    if not raw:
        raise ValueError(f"{label} must not be empty")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError(f"{label} contains control characters")
    for seg in raw.split("/"):
        if seg == "..":
            raise ValueError(f"{label} must not contain '..' segments")
    return raw


def validate_store_path(raw: str) -> str:
    """Validate that a Nix store path has canonical shape and no traversal."""
    if not isinstance(raw, str):
        raise ValueError("store_path must be a string")
    validate_cli_path(raw, label="store_path")
    if not raw.startswith(STORE_PREFIX) or not _STORE_PATH_RE.match(raw):
        raise ValueError(f"invalid Nix store path: {raw!r}")
    return raw


def package_name_from_store_path(store_path: str) -> str:
    """Extract human-readable package name from a /nix/store/<hash>-<name> path."""
    m = _STORE_NAME_RE.match(store_path)
    if m:
        return m.group(1)
    return store_path


def classify_sonames(sonames: Sequence[str]) -> dict[str, Any]:
    """Classify a package's ELF SONAMEs using RUST_PORT_REGISTRY."""
    matched: list[dict[str, str]] = []
    seen_targets: set[tuple[str, str, str]] = set()
    best_strategy = "unmapped"
    best_milestone = "M67.1 (DAB-3670)"
    best_target = "TBD (prioritize by blast radius and NAR size)"

    for soname in sonames:
        for prefix, strategy, milestone, target in RUST_PORT_REGISTRY:
            if soname.startswith(prefix):
                key = (strategy, milestone, target)
                if key not in seen_targets:
                    seen_targets.add(key)
                    matched.append(
                        {
                            "prefix": prefix,
                            "strategy": strategy,
                            "milestone": milestone,
                            "target": target,
                        }
                    )
                if _STRATEGY_PRIORITY[strategy] > _STRATEGY_PRIORITY[best_strategy]:
                    best_strategy = strategy
                    best_milestone = milestone
                    best_target = target
                break

    return {
        "strategy": best_strategy,
        "milestone": best_milestone,
        "target": best_target,
        "matched_rules": matched,
    }


def _scan_store_path_sonames(store_path: str) -> list[str]:
    """Collect shared-object filenames under <store_path>/lib without following symlinks."""
    lib_dir = Path(store_path) / "lib"
    if not lib_dir.is_dir() or lib_dir.is_symlink():
        return []
    found: set[str] = set()
    try:
        entries = sorted(os.scandir(lib_dir), key=lambda e: e.name)
    except OSError:
        return []

    for entry in entries:
        if len(found) >= MAX_SONAMES_PER_PKG:
            break
        if _SO_NAME_RE.search(entry.name):
            found.add(entry.name)
            continue
        try:
            if entry.is_dir(follow_symlinks=False):
                for sub in sorted(os.scandir(entry.path), key=lambda e: e.name):
                    if len(found) >= MAX_SONAMES_PER_PKG:
                        break
                    if _SO_NAME_RE.search(sub.name):
                        found.add(sub.name)
        except OSError:
            continue
    return sorted(found)


def load_live_closure(system_path: str) -> dict[str, Any]:
    """Query a live NixOS closure read-only using nix path-info (shell=False)."""
    validate_cli_path(system_path, label="--system-path")
    target = Path(system_path)
    if not target.exists():
        raise ValueError(f"--system-path does not exist: {system_path}")
    resolved = str(target.resolve())
    validate_cli_path(resolved, label="resolved --system-path")

    proc = subprocess.run(
        ["nix", "path-info", "--recursive", "--json", resolved],
        shell=False,
        check=False,
        capture_output=True,
        text=True,
        timeout=NIX_TIMEOUT_SECS,
    )
    if proc.returncode != 0:
        err_tail = (proc.stderr or "").strip()[:512]
        raise RuntimeError(f"nix path-info failed (rc={proc.returncode}): {err_tail}")

    raw_data = json.loads(proc.stdout)
    items: list[dict[str, Any]]
    if isinstance(raw_data, dict):
        items = []
        for path_key, meta in raw_data.items():
            if not isinstance(meta, dict):
                raise ValueError("unexpected nix path-info metadata value")
            rec = dict(meta)
            rec.setdefault("path", path_key)
            items.append(rec)
    elif isinstance(raw_data, list):
        items = raw_data
    else:
        raise ValueError("unexpected nix path-info JSON root")

    reverse_refs: dict[str, set[str]] = {}
    entries_raw: list[dict[str, Any]] = []
    for item in items:
        sp = validate_store_path(item.get("path", ""))
        nar = item.get("narSize", 0)
        if isinstance(nar, bool) or not isinstance(nar, int) or nar < 0:
            raise ValueError(f"invalid narSize for {sp}: {nar!r}")
        refs = item.get("references", [])
        if not isinstance(refs, list):
            raise ValueError(f"invalid references list for {sp}")
        reverse_refs.setdefault(sp, set())
        for ref in refs:
            ref_sp = validate_store_path(ref)
            if ref_sp != sp:
                reverse_refs.setdefault(ref_sp, set()).add(sp)
        entries_raw.append(
            {
                "store_path": sp,
                "nar_size": nar,
                "sonames": _scan_store_path_sonames(sp),
            }
        )

    for rec in entries_raw:
        rec["referrers"] = sorted(reverse_refs.get(rec["store_path"], set()))

    return {
        "system_path": system_path,
        "source": "live-nix-path-info",
        "entries": entries_raw,
    }


def load_json_fixture(json_path: str) -> dict[str, Any]:
    """Load and strictly validate an offline JSON closure fixture."""
    validate_cli_path(json_path, label="--json-input")
    path = Path(json_path)
    if not path.is_file():
        raise ValueError(f"--json-input is not a regular file: {json_path}")
    data = json.loads(path.read_text(encoding="utf-8"))

    system_path = json_path
    if isinstance(data, dict):
        if "entries" not in data or not isinstance(data["entries"], list):
            raise ValueError("JSON object fixture must contain an 'entries' list")
        raw_entries = data["entries"]
        if "system_path" in data:
            if not isinstance(data["system_path"], str):
                raise ValueError("system_path must be a string")
            system_path = validate_cli_path(data["system_path"], label="system_path")
    elif isinstance(data, list):
        raw_entries = data
    else:
        raise ValueError("JSON fixture root must be an object or list")

    entries: list[dict[str, Any]] = []
    seen_paths: set[str] = set()
    for idx, item in enumerate(raw_entries):
        if not isinstance(item, dict):
            raise ValueError(f"entry[{idx}] must be an object")
        sp = validate_store_path(item.get("store_path", ""))
        if sp in seen_paths:
            raise ValueError(f"duplicate store_path in fixture: {sp}")
        seen_paths.add(sp)

        nar = item.get("nar_size")
        if isinstance(nar, bool) or not isinstance(nar, int) or nar < 0:
            raise ValueError(f"entry[{idx}] invalid nar_size: {nar!r}")

        sonames = item.get("sonames", [])
        if not isinstance(sonames, list) or not all(isinstance(s, str) and s for s in sonames):
            raise ValueError(f"entry[{idx}] sonames must be a list of non-empty strings")

        if "referrers" in item:
            refs = item["referrers"]
            if not isinstance(refs, list) or not all(isinstance(r, str) for r in refs):
                raise ValueError(f"entry[{idx}] referrers must be a list of strings")
            dedup_refs = sorted({validate_store_path(r) for r in refs if r != sp})
            ref_count = len(dedup_refs)
        elif "referrer_count" in item:
            rc = item["referrer_count"]
            if isinstance(rc, bool) or not isinstance(rc, int) or rc < 0:
                raise ValueError(f"entry[{idx}] invalid referrer_count: {rc!r}")
            dedup_refs = []
            ref_count = rc
        else:
            dedup_refs = []
            ref_count = 0

        entries.append(
            {
                "store_path": sp,
                "nar_size": nar,
                "sonames": sorted(set(sonames)),
                "referrers": dedup_refs,
                "referrer_count": ref_count,
            }
        )

    return {
        "system_path": system_path,
        "source": "offline-json-fixture",
        "entries": entries,
    }


def build_report(
    payload: dict[str, Any],
    *,
    sort_by: str,
    top: int,
) -> dict[str, Any]:
    """Compute census totals and classified top-N shared-object packages."""
    if top < 1 or top > MAX_TOP:
        raise ValueError(f"--top must be in 1..={MAX_TOP}, got {top}")
    if sort_by not in ("blast-radius", "nar-size", "name"):
        raise ValueError(f"unsupported sort mode: {sort_by}")

    all_entries = payload["entries"]
    so_rows: list[dict[str, Any]] = []
    strategy_counts = {
        "adopt-and-extend": 0,
        "in-tree-build": 0,
        "unmapped": 0,
    }
    total_nar = 0
    total_so_nar = 0

    for entry in all_entries:
        sp = entry["store_path"]
        nar = int(entry["nar_size"])
        total_nar += nar
        sonames = list(entry.get("sonames", []))
        if not sonames:
            continue
        total_so_nar += nar
        ref_count = (
            int(entry["referrer_count"])
            if "referrer_count" in entry
            else len({r for r in entry.get("referrers", []) if r != sp})
        )
        cls = classify_sonames(sonames)
        strategy_counts[cls["strategy"]] += 1
        so_rows.append(
            {
                "package": package_name_from_store_path(sp),
                "store_path": sp,
                "referrer_count": ref_count,
                "nar_size": nar,
                "sonames": sonames,
                "strategy": cls["strategy"],
                "milestone": cls["milestone"],
                "target": cls["target"],
            }
        )

    if sort_by == "blast-radius":
        so_rows.sort(key=lambda r: (-r["referrer_count"], -r["nar_size"], r["package"]))
    elif sort_by == "nar-size":
        so_rows.sort(key=lambda r: (-r["nar_size"], -r["referrer_count"], r["package"]))
    else:
        so_rows.sort(key=lambda r: (r["package"], -r["referrer_count"], -r["nar_size"]))

    return {
        "schema": SCHEMA_VERSION,
        "system_path": payload["system_path"],
        "source": payload["source"],
        "sort": sort_by,
        "top_limit": top,
        "totals": {
            "store_paths": len(all_entries),
            "so_packages": len(so_rows),
            "total_nar_bytes": total_nar,
            "so_nar_bytes": total_so_nar,
            "strategies": strategy_counts,
        },
        "packages": so_rows[:top],
    }


def _escape_md(text: str) -> str:
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ").replace("`", "'")


def render_markdown(report: dict[str, Any]) -> str:
    """Render a census report as a concise Markdown table."""
    totals = report["totals"]
    strat = totals["strategies"]
    lines = [
        "# C-Library Closure Census",
        "",
        f"- **System path**: `{_escape_md(report['system_path'])}`",
        f"- **Source**: `{report['source']}`",
        f"- **Total store paths**: `{totals['store_paths']}`",
        f"- **Shared-object (`.so`) packages**: `{totals['so_packages']}`",
        f"- **Total NAR bytes**: `{totals['total_nar_bytes']}`",
        f"- **`.so`-package NAR bytes**: `{totals['so_nar_bytes']}`",
        (
            f"- **Strategies**: adopt-and-extend=`{strat['adopt-and-extend']}`, "
            f"in-tree-build=`{strat['in-tree-build']}`, unmapped=`{strat['unmapped']}`"
        ),
        "",
        "| Package | Referrers | NAR Bytes | Strategy | Milestone | Primary SONAMEs | Target |",
        "| --- | ---: | ---: | --- | --- | --- | --- |",
    ]
    for row in report["packages"]:
        soname_preview = ", ".join(row["sonames"][:3])
        if len(row["sonames"]) > 3:
            soname_preview += f" (+{len(row['sonames']) - 3})"
        lines.append(
            f"| `{_escape_md(row['package'])}` "
            f"| {row['referrer_count']} "
            f"| {row['nar_size']} "
            f"| `{row['strategy']}` "
            f"| {_escape_md(row['milestone'])} "
            f"| `{_escape_md(soname_preview)}` "
            f"| {_escape_md(row['target'])} |"
        )
    return "\n".join(lines) + "\n"


def _write_atomic(path_str: str, content: str) -> None:
    validate_cli_path(path_str, label="--output")
    dest = Path(path_str)
    if dest.is_symlink():
        raise ValueError(f"refusing symlink output path: {path_str}")
    parent = dest.parent
    parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".c-closure-", dir=str(parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, dest)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Read-only NixOS C-library (.so) closure census and Rust-port classifier."
    )
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument(
        "--system-path",
        help="Live NixOS system closure path to inspect read-only via nix path-info.",
    )
    src.add_argument(
        "--json-input",
        help="Offline JSON fixture describing store paths, NAR sizes, referrers, and sonames.",
    )
    parser.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="markdown",
        help="Output format (default: markdown).",
    )
    parser.add_argument(
        "--sort",
        choices=("blast-radius", "nar-size", "name"),
        default="blast-radius",
        help="Ranking order for .so packages (default: blast-radius).",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=30,
        help="Maximum number of .so packages to emit (default: 30).",
    )
    parser.add_argument(
        "--output",
        help="Optional file path for atomic output write.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.json_input is not None:
            payload = load_json_fixture(args.json_input)
        else:
            payload = load_live_closure(args.system_path)
        report = build_report(payload, sort_by=args.sort, top=args.top)
        if args.format == "json":
            rendered = json.dumps(report, indent=2) + "\n"
        else:
            rendered = render_markdown(report)
        if args.output is not None:
            _write_atomic(args.output, rendered)
        else:
            sys.stdout.write(rendered)
        return 0
    except (ValueError, RuntimeError, OSError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
        sys.stderr.write(f"audit-c-closures: error: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
