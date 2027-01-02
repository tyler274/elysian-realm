#!/usr/bin/env python3
"""Verify mandatory ElyLD linker provenance, ElyMalloc runtime mapping, and
active daemon inventory for the Elysian L1+ dogfood stack (DAB-3678, M68.4).

Pure Python 3 stdlib with zero subprocesses for ELF `.comment` parsing and
`/proc/<pid>/maps` inspection. Uses `shell=False` only when the caller
explicitly supplies `--probe-bin` for `elysia-elyld-probe --require-elymalloc`.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
from typing import Any

SCHEMA = "elysian-dogfood-verify/v1"
ELF_MAGIC = b"\x7fELF"
MAX_SECTION_BYTES = 1024 * 1024
MAX_MAPS_BYTES = 16 * 1024 * 1024
MAX_CMDLINE_BYTES = 64 * 1024
MAX_MANIFEST_BYTES = 256 * 1024
DEFAULT_TIMEOUT_S = 30.0

FALLBACK_LINKER_MARKERS = (
    "ld.bfd",
    "ld.lld",
    "gnu ld",
    "gnu gold",
    "lld ",
)


def _read_regular_file_bounded(path: Path, max_bytes: int, label: str) -> tuple[bytes | None, str | None]:
    try:
        st = os.lstat(path)
    except OSError as err:
        return None, f"{label}: cannot lstat {path}: {err}"
    if stat.S_ISLNK(st.st_mode):
        return None, f"{label}: refusing symlink {path}"
    if not stat.S_ISREG(st.st_mode):
        return None, f"{label}: not a regular file {path}"
    if st.st_size > max_bytes:
        return None, f"{label}: file exceeds {max_bytes} bytes: {path}"
    try:
        with open(path, "rb") as fh:
            data = fh.read(max_bytes + 1)
    except OSError as err:
        return None, f"{label}: cannot read {path}: {err}"
    if len(data) > max_bytes:
        return None, f"{label}: read exceeded {max_bytes} bytes: {path}"
    return data, None


def _read_proc_text_bounded(path: Path, max_bytes: int) -> tuple[str | None, str | None]:
    """Read a virtual procfs file safely without trusting st_size == 0."""
    try:
        st = os.lstat(path)
    except OSError as err:
        return None, f"cannot lstat {path}: {err}"
    if stat.S_ISLNK(st.st_mode):
        return None, f"refusing symlink {path}"
    if not stat.S_ISREG(st.st_mode):
        return None, f"not a regular file {path}"
    try:
        with open(path, "rb") as fh:
            raw = fh.read(max_bytes + 1)
    except OSError as err:
        return None, f"cannot read {path}: {err}"
    if len(raw) > max_bytes:
        return None, f"procfs file exceeded {max_bytes} bytes: {path}"
    return raw.decode("utf-8", errors="replace"), None


def parse_elf_comment_sections(path: Path) -> tuple[list[str] | None, str | None]:
    """Extract NUL-separated strings from ELF32/ELF64 `.comment` sections."""
    try:
        st = os.lstat(path)
    except OSError as err:
        return None, f"cannot lstat {path}: {err}"
    if stat.S_ISLNK(st.st_mode):
        return None, f"refusing symlink {path}"
    if not stat.S_ISREG(st.st_mode):
        return None, f"not a regular file {path}"

    try:
        with open(path, "rb") as fh:
            ident = fh.read(16)
            if len(ident) < 16 or ident[:4] != ELF_MAGIC:
                return None, f"not an ELF file: {path}"
            ei_class = ident[4]
            ei_data = ident[5]
            if ei_data == 1:
                endian = "<"
            elif ei_data == 2:
                endian = ">"
            else:
                return None, f"invalid ELF endianness {ei_data}: {path}"

            fh.seek(0)
            if ei_class == 2:
                hdr = fh.read(64)
                if len(hdr) < 64:
                    return None, f"truncated ELF64 header: {path}"
                e_shoff = struct.unpack_from(f"{endian}Q", hdr, 40)[0]
                e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(f"{endian}HHH", hdr, 58)
                if e_shentsize < 64:
                    return None, f"invalid ELF64 section header size {e_shentsize}: {path}"
            elif ei_class == 1:
                hdr = fh.read(52)
                if len(hdr) < 52:
                    return None, f"truncated ELF32 header: {path}"
                e_shoff = struct.unpack_from(f"{endian}I", hdr, 32)[0]
                e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(f"{endian}HHH", hdr, 46)
                if e_shentsize < 40:
                    return None, f"invalid ELF32 section header size {e_shentsize}: {path}"
            else:
                return None, f"unsupported ELF class {ei_class}: {path}"

            if e_shoff == 0 or e_shnum == 0:
                return None, f"ELF has no section headers: {path}"
            if e_shstrndx >= e_shnum:
                return None, f"invalid e_shstrndx {e_shstrndx}: {path}"
            table_bytes = e_shnum * e_shentsize
            if e_shoff + table_bytes > st.st_size:
                return None, f"section header table out of bounds: {path}"

            fh.seek(e_shoff)
            sh_table = fh.read(table_bytes)
            if len(sh_table) != table_bytes:
                return None, f"truncated section header table: {path}"

            def read_shdr(index: int) -> tuple[int, int, int, int]:
                base = index * e_shentsize
                if ei_class == 2:
                    sh_name = struct.unpack_from(f"{endian}I", sh_table, base)[0]
                    sh_type = struct.unpack_from(f"{endian}I", sh_table, base + 4)[0]
                    sh_offset = struct.unpack_from(f"{endian}Q", sh_table, base + 24)[0]
                    sh_size = struct.unpack_from(f"{endian}Q", sh_table, base + 32)[0]
                else:
                    sh_name = struct.unpack_from(f"{endian}I", sh_table, base)[0]
                    sh_type = struct.unpack_from(f"{endian}I", sh_table, base + 4)[0]
                    sh_offset = struct.unpack_from(f"{endian}I", sh_table, base + 16)[0]
                    sh_size = struct.unpack_from(f"{endian}I", sh_table, base + 20)[0]
                return sh_name, sh_type, sh_offset, sh_size

            _, _, str_off, str_size = read_shdr(e_shstrndx)
            if str_size > MAX_SECTION_BYTES or str_off + str_size > st.st_size:
                return None, f"invalid shstrtab bounds: {path}"
            fh.seek(str_off)
            shstrtab = fh.read(str_size)

            comments: list[str] = []
            for idx in range(e_shnum):
                sh_name, sh_type, sh_offset, sh_size = read_shdr(idx)
                if sh_name >= len(shstrtab):
                    continue
                nul = shstrtab.find(b"\x00", sh_name)
                name_bytes = shstrtab[sh_name:] if nul == -1 else shstrtab[sh_name:nul]
                if name_bytes != b".comment":
                    continue
                if sh_type == 8:  # SHT_NOBITS
                    continue
                if sh_size > MAX_SECTION_BYTES or sh_offset + sh_size > st.st_size:
                    return None, f"invalid .comment section bounds: {path}"
                fh.seek(sh_offset)
                raw_comment = fh.read(sh_size)
                for chunk in raw_comment.split(b"\x00"):
                    text = chunk.decode("utf-8", errors="replace").strip()
                    if text:
                        comments.append(text)
            return comments, None
    except OSError as err:
        return None, f"I/O error reading ELF {path}: {err}"


def verify_elyld_binary(path: Path) -> dict[str, Any]:
    comments, err = parse_elf_comment_sections(path)
    if err is not None:
        return {"path": str(path), "verdict": "fail", "detail": err, "comments": []}
    assert comments is not None
    if not comments:
        return {
            "path": str(path),
            "verdict": "fail",
            "detail": "missing .comment section or empty linker provenance",
            "comments": [],
        }
    joined = [c.lower() for c in comments]
    has_elyld = any("elyld" in c for c in joined)
    fallbacks = [m for m in FALLBACK_LINKER_MARKERS if any(m in c for c in joined)]
    if fallbacks:
        return {
            "path": str(path),
            "verdict": "fail",
            "detail": f"disallowed fallback linker marker(s) detected: {', '.join(fallbacks)}",
            "comments": comments,
        }
    if not has_elyld:
        return {
            "path": str(path),
            "verdict": "fail",
            "detail": "ElyLD marker absent from ELF .comment section",
            "comments": comments,
        }
    return {
        "path": str(path),
        "verdict": "pass",
        "detail": "ElyLD provenance verified",
        "comments": comments,
    }


def check_proc_maps(pid: int, proc_root: Path = Path("/proc")) -> dict[str, Any]:
    if pid <= 0:
        return {"pid": pid, "verdict": "fail", "mapped": False, "detail": "PID must be positive"}
    maps_path = proc_root / str(pid) / "maps"
    text, err = _read_proc_text_bounded(maps_path, MAX_MAPS_BYTES)
    if err is not None:
        return {"pid": pid, "verdict": "fail", "mapped": False, "detail": err}
    assert text is not None
    matches: list[str] = []
    for line in text.splitlines():
        parts = line.split(None, 5)
        if len(parts) < 6:
            continue
        pathname = parts[5].strip()
        if "libelymalloc" in pathname.lower():
            matches.append(pathname)
    if not matches:
        return {
            "pid": pid,
            "verdict": "fail",
            "mapped": False,
            "detail": "libelymalloc not mapped in process",
            "mappings": [],
        }
    return {
        "pid": pid,
        "verdict": "pass",
        "mapped": True,
        "detail": "libelymalloc mapped",
        "mappings": sorted(set(matches)),
    }


def check_daemon_inventory(
    expected_daemons: list[str],
    proc_root: Path = Path("/proc"),
    *,
    require_elymalloc: bool = True,
) -> dict[str, Any]:
    if not proc_root.is_dir():
        return {
            "verdict": "fail",
            "missing": list(expected_daemons),
            "unmapped": [],
            "matched": {},
            "detail": f"proc_root is not a directory: {proc_root}",
        }
    found: dict[str, list[int]] = {name: [] for name in expected_daemons}
    try:
        entries = list(proc_root.iterdir())
    except OSError as err:
        return {
            "verdict": "fail",
            "missing": list(expected_daemons),
            "unmapped": [],
            "matched": {},
            "detail": f"cannot list {proc_root}: {err}",
        }

    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        comm_text, _ = _read_proc_text_bounded(entry / "comm", 1024)
        comm = (comm_text or "").strip()
        cmd_text, _ = _read_proc_text_bounded(entry / "cmdline", MAX_CMDLINE_BYTES)
        argv0 = ""
        if cmd_text:
            argv0 = Path(cmd_text.split("\x00", 1)[0]).name
        for daemon in expected_daemons:
            # Linux comm is truncated to 15 bytes.
            if comm == daemon[:15] or argv0 == daemon:
                found[daemon].append(pid)

    missing = [d for d in expected_daemons if not found[d]]
    unmapped: list[str] = []
    if require_elymalloc:
        for daemon in expected_daemons:
            pids = found[daemon]
            if not pids:
                continue
            if not all(check_proc_maps(p, proc_root)["mapped"] for p in pids):
                unmapped.append(daemon)

    if missing or unmapped:
        parts = []
        if missing:
            parts.append(f"missing={','.join(missing)}")
        if unmapped:
            parts.append(f"without-libelymalloc={','.join(unmapped)}")
        return {
            "verdict": "fail",
            "missing": missing,
            "unmapped": unmapped,
            "matched": found,
            "detail": "; ".join(parts),
        }
    return {
        "verdict": "pass",
        "missing": [],
        "unmapped": [],
        "matched": found,
        "detail": f"{len(expected_daemons)} daemon(s) active",
    }


def run_elyld_probe(probe_bin: Path | None, timeout_s: float) -> dict[str, Any]:
    if probe_bin is None:
        return {
            "verdict": "skipped:no-probe-bin",
            "detail": "elysia-elyld-probe not supplied",
            "rc": None,
        }
    try:
        st = os.lstat(probe_bin)
    except OSError as err:
        return {"verdict": "fail", "detail": f"cannot lstat probe binary: {err}", "rc": None}
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return {"verdict": "fail", "detail": f"unsafe probe binary path: {probe_bin}", "rc": None}
    try:
        proc = subprocess.run(
            [str(probe_bin), "--require-elymalloc"],
            capture_output=True,
            text=True,
            timeout=timeout_s,
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {"verdict": "fail", "detail": f"probe timed out after {timeout_s:g}s", "rc": None}
    except OSError as err:
        return {"verdict": "fail", "detail": f"cannot execute probe: {err}", "rc": None}
    if proc.returncode == 0:
        return {"verdict": "pass", "detail": "elysia-elyld-probe passed", "rc": 0}
    tail = (proc.stderr or proc.stdout).strip().splitlines()[-1:] or ["non-zero exit"]
    return {"verdict": "fail", "detail": f"probe exit {proc.returncode}: {tail[0]}", "rc": proc.returncode}


def load_manifest_daemons(path: Path) -> tuple[list[str] | None, str | None]:
    raw, err = _read_regular_file_bounded(path, MAX_MANIFEST_BYTES, "manifest")
    if err is not None:
        return None, err
    assert raw is not None
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, f"invalid manifest JSON: {exc}"
    if not isinstance(data, dict) or data.get("schema") != "elysian-dogfood-stack/v1":
        return None, "manifest schema must be elysian-dogfood-stack/v1"
    if data.get("enableElyld") is not True or data.get("enableElymalloc") is not True:
        return None, "manifest must require both enableElyld=true and enableElymalloc=true"
    daemons = data.get("expectedDaemons")
    if not isinstance(daemons, list) or not all(isinstance(x, str) and x for x in daemons):
        return None, "manifest expectedDaemons must be a list of non-empty strings"
    return list(daemons), None


def write_output_atomic(path: Path, content: str) -> str | None:
    try:
        if os.path.lexists(path):
            st = os.lstat(path)
            if stat.S_ISLNK(st.st_mode):
                return f"refusing to overwrite symlink output path: {path}"
            if not stat.S_ISREG(st.st_mode):
                return f"output path is not a regular file: {path}"
        parent = path.parent
        parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=parent, prefix=".dogfood-verify.")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
    except OSError as err:
        return f"cannot write output {path}: {err}"
    return None


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# ElyLD + ElyMalloc Dogfood Verification",
        "",
        f"- **Schema**: `{report['schema']}`",
        f"- **Overall**: `{report['overall']}`",
        f"- **Probe**: `{report['probe']['verdict']}` ({report['probe']['detail']})",
        "",
        "| Check | Target | Verdict | Detail |",
        "| --- | --- | --- | --- |",
    ]
    for item in report["binaries"]:
        detail = item["detail"].replace("|", "\\|").replace("\n", " ")
        lines.append(f"| elf-elyld | `{item['path']}` | `{item['verdict']}` | {detail} |")
    for item in report["pids"]:
        detail = item["detail"].replace("|", "\\|").replace("\n", " ")
        lines.append(f"| proc-maps | `{item['pid']}` | `{item['verdict']}` | {detail} |")
    if report["daemons"] is not None:
        d = report["daemons"]
        detail = d["detail"].replace("|", "\\|").replace("\n", " ")
        lines.append(f"| daemons | `inventory` | `{d['verdict']}` | {detail} |")
    lines.append("")
    return "\n".join(lines)


def _positive_timeout(raw: str) -> float:
    import math

    try:
        val = float(raw)
    except ValueError as err:
        raise argparse.ArgumentTypeError(f"invalid timeout: {raw!r}") from err
    if not math.isfinite(val) or val <= 0.0:
        raise argparse.ArgumentTypeError(f"timeout must be finite and > 0: {raw!r}")
    return val


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="verify-elyld-elymalloc-dogfood",
        description="Verify ElyLD ELF provenance, ElyMalloc procfs mapping, and daemon inventory",
    )
    ap.add_argument("--binary", action="append", default=[], help="ELF binary to verify for ElyLD .comment")
    ap.add_argument("--pid", action="append", type=int, default=[], help="PID to inspect for libelymalloc mapping")
    ap.add_argument("--daemon", action="append", default=[], help="Expected daemon name in procfs")
    ap.add_argument("--manifest", default=None, help="Path to stack-manifest.json")
    ap.add_argument("--proc-root", default="/proc", help="procfs root directory (default: /proc)")
    ap.add_argument("--probe-bin", default=None, help="Optional path to elysia-elyld-probe")
    ap.add_argument("--timeout", type=_positive_timeout, default=DEFAULT_TIMEOUT_S)
    ap.add_argument("--format", choices=("json", "markdown"), default="json")
    ap.add_argument("--output", default=None, help="Atomic output file path")
    ap.add_argument("--strict", action="store_true", help="Exit 2 on incomplete/skipped checks")
    ap.add_argument("--dry-run", action="store_true", help="Print plan without reading live procfs/probe")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    expected_daemons = list(args.daemon)
    if args.manifest:
        m_daemons, err = load_manifest_daemons(Path(args.manifest))
        if err is not None:
            print(f"verify-elyld-elymalloc-dogfood: ERROR: {err}", file=sys.stderr)
            return 1
        assert m_daemons is not None
        expected_daemons.extend(m_daemons)

    if args.dry_run:
        report: dict[str, Any] = {
            "schema": SCHEMA,
            "overall": "incomplete",
            "mode": "dry-run",
            "binaries": [],
            "pids": [],
            "daemons": None,
            "probe": {"verdict": "skipped:dry-run", "detail": "dry-run mode", "rc": None},
            "planned": {
                "binaries": args.binary,
                "pids": args.pid,
                "daemons": expected_daemons,
                "probe_bin": args.probe_bin,
            },
        }
        rendered = render_markdown(report) if args.format == "markdown" else json.dumps(report, indent=2) + "\n"
        if args.output:
            werr = write_output_atomic(Path(args.output), rendered)
            if werr is not None:
                print(f"verify-elyld-elymalloc-dogfood: ERROR: {werr}", file=sys.stderr)
                return 1
        print(rendered, end="")
        return 2 if args.strict else 0

    proc_root = Path(args.proc_root)
    binaries = [verify_elyld_binary(Path(p)) for p in args.binary]
    pids = [check_proc_maps(pid, proc_root) for pid in args.pid]
    daemons = (
        check_daemon_inventory(expected_daemons, proc_root, require_elymalloc=True)
        if expected_daemons
        else None
    )
    probe = run_elyld_probe(Path(args.probe_bin) if args.probe_bin else None, args.timeout)

    any_fail = (
        any(b["verdict"] == "fail" for b in binaries)
        or any(p["verdict"] == "fail" for p in pids)
        or (daemons is not None and daemons["verdict"] == "fail")
        or probe["verdict"] == "fail"
    )
    any_skip = probe["verdict"].startswith("skipped:")
    nothing_checked = not binaries and not pids and daemons is None and any_skip

    if any_fail:
        overall = "fail"
        rc = 1
    elif any_skip or nothing_checked:
        overall = "incomplete"
        rc = 2 if args.strict else 0
    else:
        overall = "pass"
        rc = 0

    report = {
        "schema": SCHEMA,
        "overall": overall,
        "binaries": binaries,
        "pids": pids,
        "daemons": daemons,
        "probe": probe,
    }
    rendered = render_markdown(report) if args.format == "markdown" else json.dumps(report, indent=2) + "\n"
    if args.output:
        werr = write_output_atomic(Path(args.output), rendered)
        if werr is not None:
            print(f"verify-elyld-elymalloc-dogfood: ERROR: {werr}", file=sys.stderr)
            return 1
    print(rendered, end="")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
