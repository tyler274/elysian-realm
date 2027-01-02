#!/usr/bin/env python3
"""Pure-Python ELF64 OpenSSL (`OPENSSL_3*`) symbol-demand auditor (`M67.3`).

Part of Milestone M67.3 (DAB-3672). Inspects ELF64 little-endian binaries for
`DT_NEEDED` entries (`libssl.so*`, `libcrypto.so*`, `libpam.so*`,
`libcrypt.so*`) and undefined (`SHN_UNDEF`) dynamic symbols with their GNU
symbol versions (`OPENSSL_3*`, etc.) without invoking external subprocesses
(`shell=False` by construction). Supports both direct `--elf` binary scanning
and offline `--json-input` fixture aggregation.

License: MIT OR Apache-2.0
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import stat
import struct
import sys
import tempfile
from typing import Any, Sequence

SCHEMA_VERSION = "elysian-openssl-symbol-audit/v1"
MAX_ELF_BYTES = 256 * 1024 * 1024
MAX_HEADERS = 4096
MAX_SYMBOLS = 262_144
MAX_VERNEED_ENTRIES = 16_384

ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1

PT_LOAD = 1
PT_DYNAMIC = 2

DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_STRSZ = 10

SHT_DYNSYM = 11
SHT_GNU_VERSYM = 0x6FFFFFFF
SHT_GNU_VERNEED = 0x6FFFFFFE

SHN_UNDEF = 0

TARGET_LIB_PREFIXES = (
    "libssl.so",
    "libcrypto.so",
    "libpam.so",
    "libcrypt.so",
)

SSL_SYMBOL_PREFIXES = (
    "SSL_",
    "TLS_",
    "DTLS_",
    "OPENSSL_init_ssl",
)

CRYPTO_SYMBOL_PREFIXES = (
    "EVP_",
    "X509_",
    "BIO_",
    "ASN1_",
    "BN_",
    "EC_",
    "ECDSA_",
    "RSA_",
    "HMAC_",
    "SHA",
    "MD5_",
    "DES_",
    "RC4_",
    "RAND_",
    "ERR_",
    "CRYPTO_",
    "OSSL_",
    "OPENSSL_",
    "PEM_",
    "PKCS",
    "CONF_",
    "ENGINE_",
    "d2i_",
    "i2d_",
)

DEPRECATED_SYMBOL_PREFIXES = (
    "ENGINE_",
    "SSLv2",
    "SSLv3",
    "MD5_",
    "DES_",
    "RC4_",
)


def _cstr(data: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(data):
        raise ValueError(f"string table offset out of bounds: {offset}")
    end = data.find(b"\x00", offset)
    if end == -1:
        raise ValueError(f"unterminated string table entry at offset {offset}")
    return data[offset:end].decode("utf-8", errors="replace")


def _vaddr_to_offset(
    loads: list[tuple[int, int, int]], vaddr: int, size: int
) -> int:
    for p_vaddr, p_filesz, p_offset in loads:
        if vaddr >= p_vaddr and (vaddr - p_vaddr) + size <= p_filesz:
            return p_offset + (vaddr - p_vaddr)
    raise ValueError(f"virtual address range 0x{vaddr:x}+{size} not in PT_LOAD")


def _classify_symbol(name: str, version: str) -> dict[str, Any]:
    if name.startswith("pam_") or version.startswith("LIBPAM_"):
        bucket = "libpam"
        rustls_tier = "hook-separate"
        rustyssl_tier = "hook-separate"
    elif name.startswith("crypt_") or name == "crypt" or version.startswith("XCRYPT_"):
        bucket = "libcrypt"
        rustls_tier = "hook-separate"
        rustyssl_tier = "hook-separate"
    elif name.startswith(SSL_SYMBOL_PREFIXES):
        bucket = "libssl"
        rustls_tier = "ssl-surface"
        rustyssl_tier = "ssl-surface"
    elif name.startswith(CRYPTO_SYMBOL_PREFIXES) or version.startswith("OPENSSL_"):
        bucket = "libcrypto"
        rustls_tier = "crypto-gap"
        rustyssl_tier = "crypto-surface"
    else:
        bucket = "other"
        rustls_tier = "out-of-scope"
        rustyssl_tier = "out-of-scope"

    deprecated = name.startswith(DEPRECATED_SYMBOL_PREFIXES)
    return {
        "name": name,
        "version": version,
        "bucket": bucket,
        "rustls_openssl_compat": rustls_tier,
        "rustyssl": rustyssl_tier,
        "deprecated": deprecated,
    }


def _is_relevant_symbol(name: str, version: str) -> bool:
    if version.startswith(("OPENSSL_", "LIBPAM_", "XCRYPT_")):
        return True
    if name.startswith(SSL_SYMBOL_PREFIXES):
        return True
    if name.startswith(CRYPTO_SYMBOL_PREFIXES):
        return True
    if name.startswith(("pam_", "crypt_")) or name == "crypt":
        return True
    return False


def _parse_verneed_map(
    data: bytes,
    verneed_off: int,
    verneed_size: int,
    strtab: bytes,
) -> dict[int, str]:
    ver_map: dict[int, str] = {}
    end = verneed_off + verneed_size
    if end > len(data):
        raise ValueError("SHT_GNU_VERNEED extends past EOF")
    cur = verneed_off
    steps = 0
    while cur < end:
        steps += 1
        if steps > MAX_VERNEED_ENTRIES or cur + 16 > end:
            raise ValueError("malformed or oversized SHT_GNU_VERNEED table")
        _vn_version, vn_cnt, _vn_file, vn_aux, vn_next = struct.unpack_from(
            "<HHIII", data, cur
        )
        aux = cur + vn_aux
        for _ in range(vn_cnt):
            steps += 1
            if steps > MAX_VERNEED_ENTRIES or aux + 16 > end:
                raise ValueError("malformed or oversized Elf64_Vernaux entry")
            _vna_hash, _vna_flags, vna_other, vna_name, vna_next = struct.unpack_from(
                "<IHHII", data, aux
            )
            ver_name = _cstr(strtab, vna_name)
            ver_map[vna_other & 0x7FFF] = ver_name
            if vna_next == 0:
                break
            if vna_next < 16 or aux + vna_next > end:
                raise ValueError("invalid vna_next offset")
            aux += vna_next
        if vn_next == 0:
            break
        if vn_next < 16 or cur + vn_next > end:
            raise ValueError("invalid vn_next offset")
        cur += vn_next
    return ver_map


def parse_elf64_openssl_demand(data: bytes, path_label: str) -> dict[str, Any]:
    """Parse DT_NEEDED and undefined OpenSSL/PAM/libcrypt symbols from ELF64 LE bytes."""
    if len(data) < 64:
        raise ValueError("truncated ELF64 header")
    if data[:4] != ELF_MAGIC or data[4] != ELFCLASS64 or data[5] != ELFDATA2LSB:
        raise ValueError("not a little-endian ELF64 binary")

    phoff = struct.unpack_from("<Q", data, 32)[0]
    shoff = struct.unpack_from("<Q", data, 40)[0]
    phentsize, phnum, shentsize, shnum = struct.unpack_from("<HHHH", data, 54)

    if phnum > MAX_HEADERS or shnum > MAX_HEADERS:
        raise ValueError("ELF header table count exceeds safety limit")
    if phnum > 0 and (phentsize < 56 or phoff + phentsize * phnum > len(data)):
        raise ValueError("invalid or truncated program header table")
    if shnum > 0 and (shentsize < 64 or shoff + shentsize * shnum > len(data)):
        raise ValueError("invalid or truncated section header table")

    loads: list[tuple[int, int, int]] = []
    dyn_range: tuple[int, int] | None = None
    for i in range(phnum):
        base = phoff + i * phentsize
        p_type = struct.unpack_from("<I", data, base)[0]
        p_offset = struct.unpack_from("<Q", data, base + 8)[0]
        p_vaddr = struct.unpack_from("<Q", data, base + 16)[0]
        p_filesz = struct.unpack_from("<Q", data, base + 32)[0]
        if p_offset + p_filesz > len(data):
            raise ValueError("program segment extends past EOF")
        if p_type == PT_LOAD:
            loads.append((p_vaddr, p_filesz, p_offset))
        elif p_type == PT_DYNAMIC:
            dyn_range = (p_offset, p_offset + p_filesz)

    needed: list[str] = []
    if dyn_range is not None:
        dyn_start, dyn_end = dyn_range
        if (dyn_end - dyn_start) % 16 != 0:
            raise ValueError("PT_DYNAMIC size not a multiple of 16")
        strtab_vaddr: int | None = None
        strsz: int | None = None
        needed_offs: list[int] = []
        for off in range(dyn_start, dyn_end, 16):
            tag, val = struct.unpack_from("<QQ", data, off)
            if tag == DT_NULL:
                break
            if tag == DT_NEEDED:
                needed_offs.append(val)
            elif tag == DT_STRTAB:
                strtab_vaddr = val
            elif tag == DT_STRSZ:
                strsz = val
        if needed_offs:
            if strtab_vaddr is None or strsz is None:
                raise ValueError("DT_NEEDED present without DT_STRTAB/DT_STRSZ")
            strtab_off = _vaddr_to_offset(loads, strtab_vaddr, strsz)
            dynstr = data[strtab_off : strtab_off + strsz]
            for off in needed_offs:
                needed.append(_cstr(dynstr, off))

    sections: list[tuple[int, int, int, int, int]] = []
    for i in range(shnum):
        base = shoff + i * shentsize
        sh_type = struct.unpack_from("<I", data, base + 4)[0]
        sh_offset = struct.unpack_from("<Q", data, base + 24)[0]
        sh_size = struct.unpack_from("<Q", data, base + 32)[0]
        sh_link = struct.unpack_from("<I", data, base + 40)[0]
        sh_entsize = struct.unpack_from("<Q", data, base + 56)[0]
        if sh_type != 8 and sh_offset + sh_size > len(data):  # SHT_NOBITS == 8
            raise ValueError("section extends past EOF")
        sections.append((sh_type, sh_offset, sh_size, sh_link, sh_entsize))

    dynsym_sec: tuple[int, int, int, int, int] | None = None
    versym_sec: tuple[int, int, int, int, int] | None = None
    verneed_sec: tuple[int, int, int, int, int] | None = None
    for sec in sections:
        sh_type = sec[0]
        if sh_type == SHT_DYNSYM and dynsym_sec is None:
            dynsym_sec = sec
        elif sh_type == SHT_GNU_VERSYM and versym_sec is None:
            versym_sec = sec
        elif sh_type == SHT_GNU_VERNEED and verneed_sec is None:
            verneed_sec = sec

    symbols: list[dict[str, Any]] = []
    if dynsym_sec is not None:
        _, sym_off, sym_size, sym_link, sym_entsize = dynsym_sec
        if sym_entsize == 0:
            sym_entsize = 24
        if sym_entsize < 24 or sym_size % sym_entsize != 0:
            raise ValueError("invalid SHT_DYNSYM entry size")
        sym_count = sym_size // sym_entsize
        if sym_count > MAX_SYMBOLS:
            raise ValueError("SHT_DYNSYM entry count exceeds safety limit")
        if sym_link >= len(sections):
            raise ValueError("SHT_DYNSYM sh_link out of bounds")
        _, str_off, str_size, _, _ = sections[sym_link]
        sym_strtab = data[str_off : str_off + str_size]

        ver_map: dict[int, str] = {}
        if verneed_sec is not None:
            _, vn_off, vn_size, vn_link, _ = verneed_sec
            if vn_link >= len(sections):
                raise ValueError("SHT_GNU_VERNEED sh_link out of bounds")
            _, vns_off, vns_size, _, _ = sections[vn_link]
            vn_strtab = data[vns_off : vns_off + vns_size]
            ver_map = _parse_verneed_map(data, vn_off, vn_size, vn_strtab)

        versym_off: int | None = None
        if versym_sec is not None:
            _, vs_off, vs_size, _, vs_entsize = versym_sec
            if vs_entsize == 0:
                vs_entsize = 2
            if vs_entsize != 2 or vs_size < sym_count * 2:
                raise ValueError("invalid or truncated SHT_GNU_VERSYM section")
            versym_off = vs_off

        for idx in range(sym_count):
            entry_off = sym_off + idx * sym_entsize
            st_name = struct.unpack_from("<I", data, entry_off)[0]
            st_shndx = struct.unpack_from("<H", data, entry_off + 6)[0]
            if st_shndx != SHN_UNDEF or st_name == 0:
                continue
            name = _cstr(sym_strtab, st_name)
            if not name:
                continue
            version = ""
            if versym_off is not None:
                raw_ver = struct.unpack_from("<H", data, versym_off + idx * 2)[0]
                ver_idx = raw_ver & 0x7FFF
                version = ver_map.get(ver_idx, "")
            if _is_relevant_symbol(name, version):
                symbols.append(_classify_symbol(name, version))

    needed_target = sorted({n for n in needed if n.startswith(TARGET_LIB_PREFIXES)})
    symbols.sort(key=lambda s: (s["bucket"], s["version"], s["name"]))
    return {
        "path": path_label,
        "dt_needed": sorted(set(needed)),
        "target_needed": needed_target,
        "symbols": symbols,
    }


def _read_regular_file(path: Path, max_bytes: int, follow_symlinks: bool) -> bytes:
    st = os.stat(path) if follow_symlinks else os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"refusing symlink input: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"refusing non-regular input: {path}")
    if st.st_size > max_bytes:
        raise ValueError(f"input exceeds {max_bytes} bytes: {path}")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW") and not follow_symlinks:
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags)
    try:
        with os.fdopen(fd, "rb") as fh:
            raw = fh.read(max_bytes + 1)
    except Exception:
        raise
    if len(raw) > max_bytes:
        raise ValueError(f"input grew past {max_bytes} bytes: {path}")
    return raw


def _load_json_fixture(path: Path, follow_symlinks: bool) -> list[dict[str, Any]]:
    raw = _read_regular_file(path, 16 * 1024 * 1024, follow_symlinks)
    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, dict) or not isinstance(payload.get("binaries"), list):
        raise ValueError("JSON fixture must be an object with a 'binaries' list")
    records: list[dict[str, Any]] = []
    for entry in payload["binaries"]:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            raise ValueError("each fixture binary requires a string 'path'")
        needed = entry.get("dt_needed", [])
        raw_syms = entry.get("symbols", [])
        if not isinstance(needed, list) or not isinstance(raw_syms, list):
            raise ValueError("dt_needed and symbols must be lists")
        clean_needed = sorted({str(n) for n in needed})
        target_needed = sorted({n for n in clean_needed if n.startswith(TARGET_LIB_PREFIXES)})
        symbols: list[dict[str, Any]] = []
        for sym in raw_syms:
            if not isinstance(sym, dict) or not isinstance(sym.get("name"), str):
                raise ValueError("each fixture symbol requires a string 'name'")
            name = sym["name"]
            version = str(sym.get("version", ""))
            if _is_relevant_symbol(name, version):
                symbols.append(_classify_symbol(name, version))
        symbols.sort(key=lambda s: (s["bucket"], s["version"], s["name"]))
        records.append(
            {
                "path": entry["path"],
                "dt_needed": clean_needed,
                "target_needed": target_needed,
                "symbols": symbols,
            }
        )
    return records


def build_report(records: list[dict[str, Any]], backend: str) -> dict[str, Any]:
    """Aggregate per-binary symbol demand into a structured M67.3 report."""
    openssl_versions: set[str] = set()
    needed_libs: set[str] = set()
    bucket_counts = {
        "libssl": 0,
        "libcrypto": 0,
        "libpam": 0,
        "libcrypt": 0,
        "other": 0,
    }
    deprecated_symbols: set[str] = set()
    unique_syms: dict[tuple[str, str], dict[str, Any]] = {}

    for rec in records:
        needed_libs.update(rec["target_needed"])
        for sym in rec["symbols"]:
            ver = sym["version"]
            if ver.startswith("OPENSSL_3"):
                openssl_versions.add(ver)
            key = (sym["name"], ver)
            if key not in unique_syms:
                unique_syms[key] = sym
                bucket_counts[sym["bucket"]] = bucket_counts.get(sym["bucket"], 0) + 1
            if sym["deprecated"]:
                deprecated_symbols.add(sym["name"])

    ordered_syms = [unique_syms[k] for k in sorted(unique_syms)]
    summary: dict[str, Any] = {
        "binaries_scanned": len(records),
        "target_libraries_needed": sorted(needed_libs),
        "openssl_3_versions": sorted(openssl_versions),
        "unique_symbol_count": len(ordered_syms),
        "bucket_counts": bucket_counts,
        "deprecated_symbols": sorted(deprecated_symbols),
    }

    if backend in ("rustls-openssl-compat", "both"):
        summary["rustls_openssl_compat_ssl_surface"] = sum(
            1 for s in ordered_syms if s["rustls_openssl_compat"] == "ssl-surface"
        )
        summary["rustls_openssl_compat_crypto_gap"] = sum(
            1 for s in ordered_syms if s["rustls_openssl_compat"] == "crypto-gap"
        )
    if backend in ("rustyssl", "both"):
        summary["rustyssl_ssl_surface"] = sum(
            1 for s in ordered_syms if s["rustyssl"] == "ssl-surface"
        )
        summary["rustyssl_crypto_surface"] = sum(
            1 for s in ordered_syms if s["rustyssl"] == "crypto-surface"
        )

    return {
        "schema": SCHEMA_VERSION,
        "ticket": "DAB-3672",
        "backend": backend,
        "measurement_mode": "static-demand-only",
        "summary": summary,
        "unique_symbols": ordered_syms,
        "binaries": records,
    }


def render_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "# OpenSSL / Auth Symbol Demand Report (`M67.3`, `DAB-3672`)",
        "",
        f"- **Schema**: `{report['schema']}`",
        f"- **Backend view**: `{report['backend']}`",
        f"- **Binaries scanned**: `{s['binaries_scanned']}`",
        f"- **Unique symbols**: `{s['unique_symbol_count']}`",
        f"- **Target `DT_NEEDED`**: {', '.join(f'`{lib}`' for lib in s['target_libraries_needed']) or 'none'}",
        f"- **`OPENSSL_3*` versions**: {', '.join(f'`{v}`' for v in s['openssl_3_versions']) or 'none'}",
        f"- **Deprecated symbols**: {', '.join(f'`{d}`' for d in s['deprecated_symbols']) or 'none'}",
        "",
        "| Bucket | Unique Symbols |",
        "| --- | ---: |",
    ]
    for bucket, count in s["bucket_counts"].items():
        lines.append(f"| `{bucket}` | {count} |")
    if report["unique_symbols"]:
        lines.extend(
            [
                "",
                "| Symbol | Version | Bucket | `rustls-openssl-compat` | `rustyssl` | Deprecated |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for sym in report["unique_symbols"]:
            ver = sym["version"] or "-"
            dep = "yes" if sym["deprecated"] else "no"
            lines.append(
                f"| `{sym['name']}` | `{ver}` | `{sym['bucket']}` | "
                f"`{sym['rustls_openssl_compat']}` | `{sym['rustyssl']}` | {dep} |"
            )
    return "\n".join(lines) + "\n"


def _atomic_write_text(path: Path, text: str) -> None:
    if path.exists() or path.is_symlink():
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"refusing to overwrite symlink output: {path}")
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"refusing to overwrite non-regular output: {path}")
    parent = path.parent
    if not parent.exists():
        raise ValueError(f"output parent directory does not exist: {parent}")
    pst = os.lstat(parent)
    if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode):
        raise ValueError(f"output parent must be a real directory: {parent}")
    fd, tmp_name = tempfile.mkstemp(prefix=".openssl-audit-", dir=parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit ELF64 DT_NEEDED and OPENSSL_3* undefined symbol demand."
    )
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument(
        "--elf",
        nargs="+",
        metavar="PATH",
        help="One or more ELF64 little-endian binaries to inspect directly.",
    )
    src.add_argument(
        "--json-input",
        metavar="PATH",
        help="Offline JSON fixture containing pre-extracted binary symbols.",
    )
    parser.add_argument(
        "--backend",
        choices=("rustls-openssl-compat", "rustyssl", "both"),
        default="both",
        help="Backend compatibility classification view (default: both).",
    )
    parser.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="json",
        help="Output format (default: json).",
    )
    parser.add_argument(
        "--output",
        metavar="PATH",
        help="Write output atomically to PATH (refuses symlinks).",
    )
    parser.add_argument(
        "--follow-symlinks",
        action="store_true",
        help="Allow following symlink inputs (off by default).",
    )
    parser.add_argument(
        "--fail-on-deprecated",
        action="store_true",
        help="Exit 2 if any deprecated OpenSSL symbol (ENGINE_/MD5_/DES_/RC4_/SSLv2/SSLv3) is found.",
    )
    args = parser.parse_args(argv)

    try:
        if args.json_input:
            records = _load_json_fixture(Path(args.json_input), args.follow_symlinks)
        else:
            records = []
            for raw_path in args.elf:
                p = Path(raw_path)
                blob = _read_regular_file(p, MAX_ELF_BYTES, args.follow_symlinks)
                records.append(parse_elf64_openssl_demand(blob, raw_path))
        report = build_report(records, args.backend)
        rendered = (
            json.dumps(report, indent=2, sort_keys=True) + "\n"
            if args.format == "json"
            else render_markdown(report)
        )
        if args.output:
            _atomic_write_text(Path(args.output), rendered)
        else:
            sys.stdout.write(rendered)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"audit-openssl-symbols: error: {exc}\n")
        return 1

    if args.fail_on_deprecated and report["summary"]["deprecated_symbols"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
