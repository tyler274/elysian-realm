#!/usr/bin/env python3
"""Pure-Python symbol-parity auditor for M67.2 Rust compression drop-ins (DAB-3671).

Supports offline `--json-input` fixtures as well as read-only `readelf`
inspection (`shell=False`, bounded timeout) for ELF `DT_NEEDED` and exported
or undefined compression symbols.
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
from typing import Any

BASELINE_LIBRARIES: dict[str, dict[str, Any]] = {
    "libz.so.1": {
        "backend": "zlib-rs",
        "upstream": "trifecta-tech-foundation/zlib-rs (libz-rs-sys-cdylib)",
        "stage": "active",
        "required_symbols": [
            "adler32",
            "compress",
            "compress2",
            "crc32",
            "deflate",
            "deflateEnd",
            "deflateInit2_",
            "deflateInit_",
            "deflateReset",
            "gzclose",
            "gzopen",
            "gzread",
            "gzwrite",
            "inflate",
            "inflateEnd",
            "inflateInit2_",
            "inflateInit_",
            "inflateReset",
            "uncompress",
            "zError",
            "zlibCompileFlags",
            "zlibVersion",
        ],
    },
    "libbz2.so.1": {
        "backend": "libbzip2-rs",
        "upstream": "trifecta-tech-foundation/libbzip2-rs",
        "stage": "active",
        "required_symbols": [
            "BZ2_bzBuffToBuffCompress",
            "BZ2_bzBuffToBuffDecompress",
            "BZ2_bzCompress",
            "BZ2_bzCompressEnd",
            "BZ2_bzCompressInit",
            "BZ2_bzDecompress",
            "BZ2_bzDecompressEnd",
            "BZ2_bzDecompressInit",
            "BZ2_bzRead",
            "BZ2_bzReadClose",
            "BZ2_bzReadOpen",
            "BZ2_bzWrite",
            "BZ2_bzWriteClose",
            "BZ2_bzWriteOpen",
            "BZ2_bzlibVersion",
        ],
    },
    "libzstd.so.1": {
        "backend": "ruzstd",
        "upstream": "KillingSpark/zstd-rs (ruzstd C-ABI shim)",
        "stage": "staged",
        "required_symbols": [
            "ZSTD_compress",
            "ZSTD_createCCtx",
            "ZSTD_createDCtx",
            "ZSTD_decompress",
            "ZSTD_freeCCtx",
            "ZSTD_freeDCtx",
            "ZSTD_getErrorName",
            "ZSTD_getFrameContentSize",
            "ZSTD_isError",
            "ZSTD_versionNumber",
        ],
    },
    "liblzma.so.5": {
        "backend": "lzma-rs",
        "upstream": "gendx/lzma-rs (C-ABI shim)",
        "stage": "staged",
        "required_symbols": [
            "lzma_code",
            "lzma_crc32",
            "lzma_crc64",
            "lzma_easy_encoder",
            "lzma_end",
            "lzma_stream_decoder",
            "lzma_version_number",
        ],
    },
    "libbrotlidec.so.1": {
        "backend": "rust-brotli",
        "upstream": "dropbox/rust-brotli (C-ABI shim)",
        "stage": "staged",
        "required_symbols": [
            "BrotliDecoderCreateInstance",
            "BrotliDecoderDecompress",
            "BrotliDecoderDecompressStream",
            "BrotliDecoderDestroyInstance",
            "BrotliDecoderVersion",
        ],
    },
}

_DT_NEEDED_RE = re.compile(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]")
_SYMTAB_LINE_RE = re.compile(
    r"^\s*\d+:\s+[0-9a-fA-F]+\s+\d+\s+\S+\s+(\S+)\s+\S+\s+(\S+)\s+(\S+)"
)


def parse_readelf_dynamic_needed(text: str) -> list[str]:
    """Extract sorted unique `DT_NEEDED` library names from `readelf -d` output."""
    needed = {match.group(1).strip() for match in _DT_NEEDED_RE.finditer(text)}
    return sorted(needed)


def parse_readelf_symbols(text: str, *, include_undefined: bool = False) -> list[str]:
    """Extract sorted unique dynamic symbol names from `readelf -Ws` output."""
    symbols: set[str] = set()
    for line in text.splitlines():
        match = _SYMTAB_LINE_RE.match(line)
        if not match:
            continue
        binding, ndx, raw_name = match.groups()
        if binding not in {"GLOBAL", "WEAK"}:
            continue
        is_und = ndx == "UND"
        if include_undefined and not is_und:
            continue
        if not include_undefined and is_und:
            continue
        clean_name = raw_name.split("@", 1)[0]
        if clean_name:
            symbols.add(clean_name)
    return sorted(symbols)


def run_readelf(args: list[str], target: Path, timeout_s: int = 30) -> str:
    """Run `readelf` safely with `shell=False` and bounded timeout."""
    if target.is_symlink() or not target.is_file():
        raise ValueError(f"refusing non-regular ELF target: {target}")
    cmd = ["readelf", *args, str(target)]
    proc = subprocess.run(
        cmd,
        shell=False,
        check=True,
        capture_output=True,
        text=True,
        timeout=timeout_s,
    )
    return proc.stdout


def evaluate_library_parity(
    soname: str,
    provided_symbols: list[str],
    demanded_symbols: list[str] | None = None,
) -> dict[str, Any]:
    """Compare provided symbols against baseline or demanded symbol list."""
    if soname not in BASELINE_LIBRARIES:
        raise ValueError(f"unknown compression library: {soname}")
    meta = BASELINE_LIBRARIES[soname]
    baseline_set = set(meta["required_symbols"])
    required_set = set(demanded_symbols) if demanded_symbols else baseline_set
    provided_set = {s.split("@", 1)[0] for s in provided_symbols if s}

    missing = sorted(required_set - provided_set)
    extra = sorted(provided_set - baseline_set)
    matched = len(required_set) - len(missing)
    coverage_pct = (
        round((matched / len(required_set)) * 100.0, 2) if required_set else 100.0
    )
    return {
        "soname": soname,
        "backend": meta["backend"],
        "upstream": meta["upstream"],
        "stage": meta["stage"],
        "required_count": len(required_set),
        "provided_count": len(provided_set),
        "matched_count": matched,
        "coverage_pct": coverage_pct,
        "missing": missing,
        "extra": extra,
        "parity_ok": len(missing) == 0,
    }


def evaluate_fixture(
    data: dict[str, Any],
    only_library: str | None = None,
) -> dict[str, Any]:
    """Validate an offline JSON fixture and compute per-library symbol parity."""
    if not isinstance(data, dict) or not isinstance(data.get("libraries"), list):
        raise ValueError("fixture must be a JSON object with a 'libraries' list")
    results: list[dict[str, Any]] = []
    for entry in data["libraries"]:
        if not isinstance(entry, dict):
            raise ValueError("each library entry must be an object")
        soname = entry.get("soname")
        provided = entry.get("provided_symbols")
        demanded = entry.get("demanded_symbols")
        if not isinstance(soname, str):
            raise ValueError("library entry missing string 'soname'")
        if not isinstance(provided, list) or not all(isinstance(s, str) for s in provided):
            raise ValueError(f"library {soname} 'provided_symbols' must be a list of strings")
        if demanded is not None and (
            not isinstance(demanded, list) or not all(isinstance(s, str) for s in demanded)
        ):
            raise ValueError(f"library {soname} 'demanded_symbols' must be a list of strings")
        if only_library is not None and soname != only_library:
            continue
        results.append(evaluate_library_parity(soname, provided, demanded))
    if only_library is not None and not results:
        raise ValueError(f"library {only_library} not found in input")
    return {
        "milestone": "M67.2",
        "ticket": "DAB-3671",
        "mode": "offline-fixture",
        "libraries": results,
        "all_parity_ok": all(item["parity_ok"] for item in results),
    }


def format_markdown(report: dict[str, Any]) -> str:
    """Render a parity report as a concise Markdown table."""
    lines = [
        "# M67.2 Rust Compression Symbol Parity Report (`DAB-3671`)",
        "",
        "| SONAME | Backend | Stage | Matched / Required | Coverage | Parity | Missing |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for item in report["libraries"]:
        status = "OK" if item["parity_ok"] else "MISSING"
        missing = ", ".join(item["missing"]) if item["missing"] else "-"
        lines.append(
            f"| `{item['soname']}` | `{item['backend']}` | `{item['stage']}` "
            f"| {item['matched_count']} / {item['required_count']} "
            f"| {item['coverage_pct']:.2f}% | {status} | {missing} |"
        )
    return "\n".join(lines) + "\n"


def atomic_write_output(path: Path, text: str) -> None:
    """Atomically write output while refusing symlink targets."""
    if path.exists() and path.is_symlink():
        raise ValueError(f"refusing symlink output path: {path}")
    if path.is_symlink():
        raise ValueError(f"refusing symlink output path: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.tmp.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Audit symbol parity for M67.2 Rust compression drop-in libraries."
    )
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument(
        "--json-input",
        type=Path,
        help="Offline JSON fixture containing library symbol lists.",
    )
    src.add_argument(
        "--elf",
        type=Path,
        help="Path to a candidate shared object inspected via readelf.",
    )
    parser.add_argument(
        "--soname",
        help="Target SONAME (required with --elf, or filters --json-input).",
    )
    parser.add_argument(
        "--demand-elf",
        type=Path,
        help="Optional consumer ELF binary whose UND symbols define demand.",
    )
    parser.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="json",
        help="Output format.",
    )
    parser.add_argument(
        "--fail-on-missing",
        action="store_true",
        help="Exit non-zero if any required or demanded symbol is missing.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Optional output file path (atomic write, symlink rejected).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.json_input is not None:
            raw = args.json_input.read_text(encoding="utf-8")
            data = json.loads(raw)
            report = evaluate_fixture(data, only_library=args.soname)
        else:
            if not args.soname:
                raise ValueError("--soname is required when using --elf")
            sym_text = run_readelf(["-Ws", "--wide"], args.elf)
            provided = parse_readelf_symbols(sym_text, include_undefined=False)
            demanded: list[str] | None = None
            if args.demand_elf is not None:
                dyn_text = run_readelf(["-d"], args.demand_elf)
                needed = parse_readelf_dynamic_needed(dyn_text)
                if args.soname in needed:
                    und_text = run_readelf(["-Ws", "--wide"], args.demand_elf)
                    demanded = parse_readelf_symbols(und_text, include_undefined=True)
            item = evaluate_library_parity(args.soname, provided, demanded)
            report = {
                "milestone": "M67.2",
                "ticket": "DAB-3671",
                "mode": "readelf",
                "libraries": [item],
                "all_parity_ok": item["parity_ok"],
            }
        rendered = (
            json.dumps(report, indent=2, sort_keys=True) + "\n"
            if args.format == "json"
            else format_markdown(report)
        )
        if args.output is not None:
            atomic_write_output(args.output, rendered)
        else:
            sys.stdout.write(rendered)
    except (OSError, ValueError, json.JSONDecodeError, subprocess.SubprocessError) as exc:
        sys.stderr.write(f"audit-compression-symbols: {exc}\n")
        return 2
    if args.fail_on_missing and not report["all_parity_ok"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
