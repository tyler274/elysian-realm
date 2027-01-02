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
import struct
import subprocess
import sys
import tempfile
from typing import Any, Sequence

SCHEMA_VERSION = "elysian-c-closure-census/v1"
SYMBOL_CENSUS_SCHEMA_VERSION = "elysian-c-closure-symbols/v1"
STORE_PREFIX = "/nix/store/"
MAX_TOP = 10_000
MAX_SONAMES_PER_PKG = 256
NIX_TIMEOUT_SECS = 60

MAX_ELF_BYTES = 256 * 1024 * 1024
MAX_ELF_SECTIONS = 65_535
MAX_ELF_PHDRS = 65_535
MAX_ELF_SYMBOLS = 2_000_000
MAX_DYN_ENTRIES = 65_536
MAX_CSTR_LEN = 4_096

_ELFMAG = b"\x7fELF"
_ELFCLASS64 = 2
_ELFDATA2LSB = 1
_ELFDATA2MSB = 2
_SHT_STRTAB = 3
_SHT_DYNAMIC = 6
_SHT_DYNSYM = 11
_PT_LOAD = 1
_PT_DYNAMIC = 2
_DT_NULL = 0
_DT_NEEDED = 1
_DT_STRTAB = 5
_DT_STRSZ = 10
_DT_SONAME = 14
_SHN_UNDEF = 0
_STB_WEAK = 2

# Priority target libraries for M67.2/M67.4/M67.5 symbol census.
M67_CLOSURE_SYMBOL_TARGETS: tuple[str, ...] = (
    "libz.so.1",
    "libbz2.so.1",
    "libzstd.so.1",
    "liblzma.so.5",
    "libwayland-client.so.0",
    "libwayland-server.so.0",
    "libxkbcommon.so.0",
    "libpng16.so.16",
    "libjpeg.so.62",
    "libfreetype.so.6",
    "libharfbuzz.so.0",
)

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


def _read_cstr(data: bytes, offset: int, limit: int) -> str:
    """Read a bounded NUL-terminated string inside data[offset:limit]."""
    if offset < 0 or offset >= limit or limit > len(data):
        raise ValueError(f"ELF string table offset out of bounds: {offset}")
    scan_end = min(limit, offset + MAX_CSTR_LEN + 1)
    nul = data.find(b"\x00", offset, scan_end)
    if nul == -1:
        raise ValueError(f"unterminated or oversized ELF string at offset {offset}")
    return data[offset:nul].decode("utf-8", errors="replace")


def _vaddr_to_file_offset(vaddr: int, load_segments: Sequence[tuple[int, int, int]]) -> int | None:
    """Translate a virtual address to a file offset using PT_LOAD segments."""
    for p_vaddr, p_offset, p_filesz in load_segments:
        if p_vaddr <= vaddr < p_vaddr + p_filesz:
            return p_offset + (vaddr - p_vaddr)
    return None


def _parse_dynamic_table(
    data: bytes,
    endian: str,
    dyn_off: int,
    dyn_size: int,
    dyn_entsize: int,
    strtab_off: int,
    strtab_limit: int,
) -> tuple[list[str], str | None]:
    """Extract ordered unique DT_NEEDED entries and optional DT_SONAME."""
    if dyn_entsize < 16 or dyn_size < 0 or dyn_off < 0 or dyn_off + dyn_size > len(data):
        raise ValueError("invalid ELF64 dynamic section bounds")
    entry_count = dyn_size // dyn_entsize
    if entry_count > MAX_DYN_ENTRIES:
        raise ValueError(f"ELF64 dynamic entry count exceeds limit: {entry_count}")

    needed: list[str] = []
    seen_needed: set[str] = set()
    soname: str | None = None
    for idx in range(entry_count):
        d_tag, d_val = struct.unpack_from(f"{endian}qQ", data, dyn_off + idx * dyn_entsize)
        if d_tag == _DT_NULL:
            break
        if d_tag == _DT_NEEDED:
            name = _read_cstr(data, strtab_off + d_val, strtab_limit)
            if name and name not in seen_needed:
                seen_needed.add(name)
                needed.append(name)
        elif d_tag == _DT_SONAME and soname is None:
            soname = _read_cstr(data, strtab_off + d_val, strtab_limit)
    return needed, soname


def parse_elf64_deps_and_undef_symbols(
    data: bytes,
    *,
    source: str = "<memory>",
) -> dict[str, Any]:
    """Parse DT_NEEDED, DT_SONAME, and undefined dynsym entries from raw ELF64 bytes."""
    size = len(data)
    if size < 64 or data[:4] != _ELFMAG:
        raise ValueError(f"{source}: not an ELF file")
    if data[4] != _ELFCLASS64:
        raise ValueError(f"{source}: unsupported ELF class {data[4]} (expected ELF64)")
    ei_data = data[5]
    if ei_data == _ELFDATA2LSB:
        endian = "<"
        endian_name = "little"
    elif ei_data == _ELFDATA2MSB:
        endian = ">"
        endian_name = "big"
    else:
        raise ValueError(f"{source}: unsupported ELF data encoding {ei_data}")

    (
        _e_type,
        e_machine,
        _e_version,
        _e_entry,
        e_phoff,
        e_shoff,
        _e_flags,
        e_ehsize,
        e_phentsize,
        e_phnum,
        e_shentsize,
        e_shnum,
        _e_shstrndx,
    ) = struct.unpack_from(f"{endian}HHIQQQIHHHHHH", data, 16)

    if e_ehsize < 64:
        raise ValueError(f"{source}: invalid ELF64 header size {e_ehsize}")

    shdrs: list[tuple[int, int, int, int, int, int]] = []
    if e_shoff != 0 and e_shnum != 0:
        if e_shentsize < 64 or e_shnum > MAX_ELF_SECTIONS:
            raise ValueError(f"{source}: invalid ELF64 section header table geometry")
        sh_end = e_shoff + e_shnum * e_shentsize
        if sh_end > size:
            raise ValueError(f"{source}: truncated ELF64 section header table")
        for idx in range(e_shnum):
            (
                _sh_name,
                sh_type,
                _sh_flags,
                _sh_addr,
                sh_offset,
                sh_size,
                sh_link,
                _sh_info,
                _sh_addralign,
                sh_entsize,
            ) = struct.unpack_from(f"{endian}IIQQQQIIQQ", data, e_shoff + idx * e_shentsize)
            shdrs.append((sh_type, sh_offset, sh_size, sh_link, sh_entsize, idx))

    load_segments: list[tuple[int, int, int]] = []
    pt_dynamic: tuple[int, int] | None = None
    if e_phoff != 0 and e_phnum != 0:
        if e_phentsize < 56 or e_phnum > MAX_ELF_PHDRS:
            raise ValueError(f"{source}: invalid ELF64 program header table geometry")
        ph_end = e_phoff + e_phnum * e_phentsize
        if ph_end > size:
            raise ValueError(f"{source}: truncated ELF64 program header table")
        for idx in range(e_phnum):
            (
                p_type,
                _p_flags,
                p_offset,
                p_vaddr,
                _p_paddr,
                p_filesz,
                _p_memsz,
                _p_align,
            ) = struct.unpack_from(f"{endian}IIQQQQQQ", data, e_phoff + idx * e_phentsize)
            if p_offset + p_filesz > size:
                raise ValueError(f"{source}: truncated ELF64 program segment {idx}")
            if p_type == _PT_LOAD:
                load_segments.append((p_vaddr, p_offset, p_filesz))
            elif p_type == _PT_DYNAMIC and pt_dynamic is None:
                pt_dynamic = (p_offset, p_filesz)

    dt_needed: list[str] = []
    seen_needed: set[str] = set()
    soname: str | None = None
    parsed_dynamic = False

    for sh_type, sh_offset, sh_size, sh_link, sh_entsize, _idx in shdrs:
        if sh_type != _SHT_DYNAMIC:
            continue
        if sh_link >= len(shdrs):
            raise ValueError(f"{source}: SHT_DYNAMIC sh_link out of range: {sh_link}")
        str_type, str_off, str_size, _str_link, _str_entsize, _str_idx = shdrs[sh_link]
        if str_type != _SHT_STRTAB or str_off + str_size > size:
            raise ValueError(f"{source}: invalid SHT_DYNAMIC string table section {sh_link}")
        needed_part, so_part = _parse_dynamic_table(
            data,
            endian,
            sh_offset,
            sh_size,
            sh_entsize or 16,
            str_off,
            str_off + str_size,
        )
        for dep in needed_part:
            if dep not in seen_needed:
                seen_needed.add(dep)
                dt_needed.append(dep)
        if soname is None and so_part is not None:
            soname = so_part
        parsed_dynamic = True

    if not parsed_dynamic and pt_dynamic is not None:
        dyn_off, dyn_size = pt_dynamic
        entry_count = dyn_size // 16
        if entry_count > MAX_DYN_ENTRIES:
            raise ValueError(f"{source}: ELF64 PT_DYNAMIC entry count exceeds limit: {entry_count}")
        str_vaddr: int | None = None
        str_size_val: int | None = None
        for idx in range(entry_count):
            d_tag, d_val = struct.unpack_from(f"{endian}qQ", data, dyn_off + idx * 16)
            if d_tag == _DT_NULL:
                break
            if d_tag == _DT_STRTAB:
                str_vaddr = d_val
            elif d_tag == _DT_STRSZ:
                str_size_val = d_val
        if str_vaddr is not None and str_size_val is not None:
            str_off = _vaddr_to_file_offset(str_vaddr, load_segments)
            if str_off is None or str_off + str_size_val > size:
                raise ValueError(f"{source}: PT_DYNAMIC DT_STRTAB out of bounds")
            needed_part, so_part = _parse_dynamic_table(
                data,
                endian,
                dyn_off,
                dyn_size,
                16,
                str_off,
                str_off + str_size_val,
            )
            dt_needed = needed_part
            soname = so_part

    undef_syms: set[str] = set()
    weak_undef_syms: set[str] = set()
    for sh_type, sh_offset, sh_size, sh_link, sh_entsize, _idx in shdrs:
        if sh_type != _SHT_DYNSYM:
            continue
        entsize = sh_entsize or 24
        if entsize < 24 or sh_offset + sh_size > size or sh_size % entsize != 0:
            raise ValueError(f"{source}: invalid SHT_DYNSYM section bounds")
        if sh_link >= len(shdrs):
            raise ValueError(f"{source}: SHT_DYNSYM sh_link out of range: {sh_link}")
        str_type, str_off, str_size, _str_link, _str_entsize, _str_idx = shdrs[sh_link]
        if str_type != _SHT_STRTAB or str_off + str_size > size:
            raise ValueError(f"{source}: invalid SHT_DYNSYM string table section {sh_link}")
        sym_count = sh_size // entsize
        if sym_count > MAX_ELF_SYMBOLS:
            raise ValueError(f"{source}: SHT_DYNSYM symbol count exceeds limit: {sym_count}")
        str_limit = str_off + str_size
        for idx in range(sym_count):
            st_name, st_info, _st_other, st_shndx, _st_value, _st_size = struct.unpack_from(
                f"{endian}IBBHQQ", data, sh_offset + idx * entsize
            )
            if st_shndx == _SHN_UNDEF and st_name != 0:
                sym = _read_cstr(data, str_off + st_name, str_limit)
                if sym:
                    undef_syms.add(sym)
                    if (st_info >> 4) == _STB_WEAK:
                        weak_undef_syms.add(sym)

    candidate_names: list[str] = []
    if soname:
        candidate_names.append(soname)
    base_name = Path(source).name
    if base_name and base_name not in candidate_names:
        candidate_names.append(base_name)
    target_matches = [t for t in M67_CLOSURE_SYMBOL_TARGETS if t in candidate_names]
    sorted_undef = sorted(undef_syms)
    return {
        "path": source,
        "soname": soname,
        "elf_class": 64,
        "endian": endian_name,
        "e_machine": e_machine,
        "dt_needed": dt_needed,
        "dt_needed_count": len(dt_needed),
        "undefined_symbols": sorted_undef,
        "undefined_symbol_count": len(sorted_undef),
        "weak_undefined_symbol_count": len(weak_undef_syms),
        "target_matches": target_matches,
        "classification": classify_sonames(candidate_names),
    }


def inspect_elf64_file(path_str: str) -> dict[str, Any]:
    """Read and parse a single ELF64 file with pure Python (no subprocesses)."""
    validate_cli_path(path_str, label="--elf")
    path = Path(path_str)
    if not path.is_file():
        raise ValueError(f"--elf is not a regular file: {path_str}")
    st = path.stat()
    if st.st_size > MAX_ELF_BYTES:
        raise ValueError(f"--elf exceeds maximum size ({MAX_ELF_BYTES} bytes): {path_str}")
    return parse_elf64_deps_and_undef_symbols(path.read_bytes(), source=path_str)


def _scan_store_path_elf_reports(store_path: str) -> list[dict[str, Any]]:
    """Inspect regular ELF64 shared objects under <store_path>/lib in-process."""
    lib_dir = Path(store_path) / "lib"
    if not lib_dir.is_dir() or lib_dir.is_symlink():
        return []
    reports: list[dict[str, Any]] = []
    try:
        entries = sorted(os.scandir(lib_dir), key=lambda e: e.name)
    except OSError:
        return []

    def _maybe_parse(entry_path: str, name: str, is_reg: bool, is_link: bool) -> None:
        if len(reports) >= MAX_SONAMES_PER_PKG or not is_reg or is_link:
            return
        if not _SO_NAME_RE.search(name):
            return
        try:
            reports.append(inspect_elf64_file(entry_path))
        except (ValueError, OSError):
            return

    for entry in entries:
        if len(reports) >= MAX_SONAMES_PER_PKG:
            break
        try:
            is_link = entry.is_symlink()
            if _SO_NAME_RE.search(entry.name):
                _maybe_parse(entry.path, entry.name, entry.is_file(follow_symlinks=False), is_link)
                continue
            if entry.is_dir(follow_symlinks=False):
                for sub in sorted(os.scandir(entry.path), key=lambda e: e.name):
                    if len(reports) >= MAX_SONAMES_PER_PKG:
                        break
                    _maybe_parse(
                        sub.path,
                        sub.name,
                        sub.is_file(follow_symlinks=False),
                        sub.is_symlink(),
                    )
        except OSError:
            continue
    return reports


def build_symbol_census_report(
    elf_reports: Sequence[dict[str, Any]],
    *,
    observed_sonames: Sequence[str] = (),
    source: str = "elf64-pure-python",
) -> dict[str, Any]:
    """Aggregate pure-Python ELF64 DT_NEEDED and undefined symbol counts for M67 targets."""
    observed_set = set(observed_sonames)
    all_dt_needed: set[str] = set()
    all_undef: set[str] = set()
    dep_counts: dict[str, int] = {}

    for rec in elf_reports:
        for dep in rec["dt_needed"]:
            all_dt_needed.add(dep)
            dep_counts[dep] = dep_counts.get(dep, 0) + 1
        all_undef.update(rec["undefined_symbols"])

    target_rows: list[dict[str, Any]] = []
    measured_count = 0
    for target_so in M67_CLOSURE_SYMBOL_TARGETS:
        matched_files = [
            rec
            for rec in elf_reports
            if target_so in rec["target_matches"]
        ]
        cls = classify_sonames([target_so])
        if matched_files:
            measured_count += 1
            merged_deps: set[str] = set()
            merged_undef: set[str] = set()
            for rec in matched_files:
                merged_deps.update(rec["dt_needed"])
                merged_undef.update(rec["undefined_symbols"])
            status = "measured"
            present = True
            dt_needed_count: int | None = len(merged_deps)
            undef_count: int | None = len(merged_undef)
        else:
            status = "PendingLive"
            present = target_so in observed_set
            dt_needed_count = None
            undef_count = None
        target_rows.append(
            {
                "soname": target_so,
                "present": present,
                "status": status,
                "strategy": cls["strategy"],
                "milestone": cls["milestone"],
                "target": cls["target"],
                "matched_files": [rec["path"] for rec in matched_files],
                "dt_needed_count": dt_needed_count,
                "undefined_symbol_count": undef_count,
                "referenced_by_count": dep_counts.get(target_so, 0),
            }
        )

    histogram = [
        {"soname": soname, "count": count}
        for soname, count in sorted(dep_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    ]
    return {
        "schema": SYMBOL_CENSUS_SCHEMA_VERSION,
        "source": source,
        "totals": {
            "elf_files_scanned": len(elf_reports),
            "target_libraries_total": len(M67_CLOSURE_SYMBOL_TARGETS),
            "target_libraries_measured": measured_count,
            "target_libraries_pending_live": len(M67_CLOSURE_SYMBOL_TARGETS) - measured_count,
            "total_dt_needed_edges": sum(rec["dt_needed_count"] for rec in elf_reports),
            "unique_dt_needed": len(all_dt_needed),
            "total_undefined_symbols": sum(rec["undefined_symbol_count"] for rec in elf_reports),
            "unique_undefined_symbols": len(all_undef),
        },
        "target_libraries": target_rows,
        "dt_needed_histogram": histogram,
        "elf_files": list(elf_reports),
    }


def render_symbol_census_markdown(report: dict[str, Any]) -> str:
    """Render an ELF64 DT_NEEDED and undefined symbol census as Markdown."""
    totals = report["totals"]
    lines = [
        "# C-Library Closure Symbol Census",
        "",
        f"- **Source**: `{_escape_md(report['source'])}`",
        f"- **ELF64 files scanned**: `{totals['elf_files_scanned']}`",
        (
            f"- **M67 target libraries**: total=`{totals['target_libraries_total']}`, "
            f"measured=`{totals['target_libraries_measured']}`, "
            f"PendingLive=`{totals['target_libraries_pending_live']}`"
        ),
        (
            f"- **DT_NEEDED**: edges=`{totals['total_dt_needed_edges']}`, "
            f"unique=`{totals['unique_dt_needed']}`"
        ),
        (
            f"- **Undefined symbols**: total=`{totals['total_undefined_symbols']}`, "
            f"unique=`{totals['unique_undefined_symbols']}`"
        ),
        "",
        "| Target SONAME | Status | Strategy | Milestone | DT_NEEDED | Undefined Symbols | Ref By |",
        "| --- | --- | --- | --- | ---: | ---: | ---: |",
    ]
    for row in report["target_libraries"]:
        needed_cell = "-" if row["dt_needed_count"] is None else str(row["dt_needed_count"])
        undef_cell = (
            "-"
            if row["undefined_symbol_count"] is None
            else str(row["undefined_symbol_count"])
        )
        lines.append(
            f"| `{_escape_md(row['soname'])}` "
            f"| `{row['status']}` "
            f"| `{row['strategy']}` "
            f"| {_escape_md(row['milestone'])} "
            f"| {needed_cell} "
            f"| {undef_cell} "
            f"| {row['referenced_by_count']} |"
        )
    if report["elf_files"]:
        lines.extend(
            [
                "",
                "## Scanned ELF64 Files",
                "",
                "| Path | SONAME | DT_NEEDED | Undefined | Weak Undef |",
                "| --- | --- | ---: | ---: | ---: |",
            ]
        )
        for rec in report["elf_files"]:
            lines.append(
                f"| `{_escape_md(rec['path'])}` "
                f"| `{_escape_md(rec['soname'] or '-')}` "
                f"| {rec['dt_needed_count']} "
                f"| {rec['undefined_symbol_count']} "
                f"| {rec['weak_undefined_symbol_count']} |"
            )
    return "\n".join(lines) + "\n"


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
    src = parser.add_mutually_exclusive_group(required=False)
    src.add_argument(
        "--system-path",
        help="Live NixOS system closure path to inspect read-only via nix path-info.",
    )
    src.add_argument(
        "--json-input",
        help="Offline JSON fixture describing store paths, NAR sizes, referrers, and sonames.",
    )
    src.add_argument(
        "--elf",
        action="append",
        dest="elf_paths",
        help="ELF64 file path to inspect in pure Python for DT_NEEDED and undefined symbols (repeatable).",
    )
    parser.add_argument(
        "--closure-symbols",
        action="store_true",
        help="Emit pure-Python ELF64 DT_NEEDED and undefined symbol census for M67.2/M67.4/M67.5 targets.",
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
        if args.elf_paths:
            elf_reports = [inspect_elf64_file(p) for p in args.elf_paths]
            sym_report = build_symbol_census_report(
                elf_reports,
                source="elf64-pure-python",
            )
            rendered = (
                json.dumps(sym_report, indent=2) + "\n"
                if args.format == "json"
                else render_symbol_census_markdown(sym_report)
            )
        elif args.json_input is not None:
            payload = load_json_fixture(args.json_input)
            report = build_report(payload, sort_by=args.sort, top=args.top)
            if args.closure_symbols:
                observed = sorted(
                    {s for entry in payload["entries"] for s in entry.get("sonames", [])}
                )
                report["closure_symbols"] = build_symbol_census_report(
                    [],
                    observed_sonames=observed,
                    source="offline-json-fixture-PendingLive",
                )
            if args.format == "json":
                rendered = json.dumps(report, indent=2) + "\n"
            else:
                rendered = render_markdown(report)
                if args.closure_symbols:
                    rendered += "\n" + render_symbol_census_markdown(report["closure_symbols"])
        elif args.system_path is not None:
            payload = load_live_closure(args.system_path)
            report = build_report(payload, sort_by=args.sort, top=args.top)
            if args.closure_symbols:
                elf_reports = []
                observed_set: set[str] = set()
                for entry in payload["entries"]:
                    observed_set.update(entry.get("sonames", []))
                    elf_reports.extend(_scan_store_path_elf_reports(entry["store_path"]))
                report["closure_symbols"] = build_symbol_census_report(
                    elf_reports,
                    observed_sonames=sorted(observed_set),
                    source="live-nix-path-info-elf64-pure-python",
                )
            if args.format == "json":
                rendered = json.dumps(report, indent=2) + "\n"
            else:
                rendered = render_markdown(report)
                if args.closure_symbols:
                    rendered += "\n" + render_symbol_census_markdown(report["closure_symbols"])
        elif args.closure_symbols:
            sym_report = build_symbol_census_report(
                [],
                source="m67-target-registry-PendingLive",
            )
            rendered = (
                json.dumps(sym_report, indent=2) + "\n"
                if args.format == "json"
                else render_symbol_census_markdown(sym_report)
            )
        else:
            raise ValueError(
                "one of --system-path, --json-input, --elf, or --closure-symbols is required"
            )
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
