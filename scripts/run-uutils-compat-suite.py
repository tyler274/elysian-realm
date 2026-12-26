#!/usr/bin/env python3
"""Differential GNU vs uutils compatibility suite for elysian-realm (DAB-1502).

Pure stdlib, argv-only (shell=False), deterministic LC_ALL=C environment.
Compares raw stdout bytes, stderr presence/bytes, and exit codes across 8
operational domains (systemd, storage, dev, ci, crypto, vcs, zfs, elygit)
including non-UTF-8 payloads/filenames, symlink/dangling-symlink semantics,
symlink-escape containment, and missing-binary fallback detection.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Callable

SCHEMA = "elysian-uutils-compat-baseline/v1"
NIX_STORE_DIR_RE = re.compile(r"^/nix/store/[0-9a-df-np-sv-z]{32}-[A-Za-z0-9._+-]+$")
CORE_REQUIRED_UTILS = (
    "cat",
    "chmod",
    "cp",
    "cut",
    "date",
    "dd",
    "dirname",
    "basename",
    "du",
    "env",
    "expr",
    "false",
    "head",
    "id",
    "install",
    "join",
    "ln",
    "ls",
    "md5sum",
    "mkdir",
    "mktemp",
    "mv",
    "nl",
    "numfmt",
    "od",
    "paste",
    "printf",
    "readlink",
    "realpath",
    "rm",
    "seq",
    "sha1sum",
    "sha256sum",
    "sha384sum",
    "sha512sum",
    "sort",
    "split",
    "stat",
    "tail",
    "tee",
    "test",
    "timeout",
    "tr",
    "true",
    "truncate",
    "uname",
    "uniq",
    "wc",
)
DOMAINS = ("systemd", "storage", "dev", "ci", "crypto", "vcs", "zfs", "elygit")
DEFAULT_GNU_CORE = "/nix/store/dq6g7c4js4914pngiy51mj19jj1fnd27-coreutils-9.12"
DEFAULT_UU_CORE = "/nix/store/0vgcx6hpqh7l14isjh0hinfdww6qv5pi-uutils-coreutils-0.13.0"
DEFAULT_GNU_FIND = "/nix/store/m1zh4kxi9s7ybkngk8lhxvsvjss4nr9s-findutils-4.11.0"
DEFAULT_UU_FIND = "/nix/store/011h5v1l3libbc4d438fzsn400c4x6qi-uutils-findutils-0.11.0"
DEFAULT_GNU_DIFF = "/nix/store/i38jsv0p4w31zgsyl5621fpkiy8jv08i-diffutils-3.12"
DEFAULT_UU_DIFF = "/nix/store/a22mrxlj5z0dwsxky7vi3rx56a3c20ih-uutils-diffutils-0.6.0"


@dataclass(frozen=True)
class Toolchain:
    """Resolved Nix-store root directories for GNU and uutils packages."""

    gnu_core: Path
    uu_core: Path
    gnu_find: Path
    uu_find: Path
    gnu_diff: Path
    uu_diff: Path

    def bin_path(self, side: str, tier: str, name: str) -> Path:
        mapping = {
            ("gnu", "core"): self.gnu_core,
            ("uu", "core"): self.uu_core,
            ("gnu", "find"): self.gnu_find,
            ("uu", "find"): self.uu_find,
            ("gnu", "diff"): self.gnu_diff,
            ("uu", "diff"): self.uu_diff,
        }
        return mapping[(side, tier)] / "bin" / name


def is_valid_nix_store_dir(path_str: str) -> bool:
    """Return True iff path_str is a canonical /nix/store/<32-base32>-<name> path."""
    if not path_str or len(path_str) > 256:
        return False
    if any(ch in path_str for ch in ("\\", ":", " ", "\t", "\n", "\r", "//")):
        return False
    if ".." in path_str.split("/"):
        return False
    return bool(NIX_STORE_DIR_RE.match(path_str))


def ensure_confined(sandbox: Path, candidate: Path) -> bool:
    """Fail-closed containment check preventing symlink escape outside sandbox."""
    root = os.path.realpath(os.fsencode(sandbox))
    target = os.path.realpath(os.fsencode(candidate))
    return target == root or target.startswith(root + b"/")


def read_confined_bytes(sandbox: Path, rel_path: Path) -> bytes:
    """Read a regular file inside sandbox without following symlinks."""
    full = sandbox / rel_path
    if not ensure_confined(sandbox, full.parent):
        raise ValueError(f"parent directory escapes sandbox: {full.parent}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(os.fsencode(full), flags)
    try:
        chunks: list[bytes] = []
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            chunks.append(buf)
        return b"".join(chunks)
    finally:
        os.close(fd)


def run_bin(
    exe: Path,
    args: list[bytes | str],
    *,
    cwd: Path,
    stdin_bytes: bytes = b"",
    path_prefix: Path | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """Invoke a single binary directly with shell=False and minimal LC_ALL=C env."""
    env = {"LC_ALL": "C", "TZ": "UTC", "HOME": str(cwd)}
    if path_prefix is not None:
        env["PATH"] = str(path_prefix / "bin")
    else:
        env["PATH"] = str(exe.parent)
    argv = [os.fsencode(exe)] + [
        a if isinstance(a, bytes) else a.encode("utf-8") for a in args
    ]
    return subprocess.run(
        argv,
        input=stdin_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=cwd,
        env=env,
        shell=False,
        timeout=15,
        check=False,
    )


def discover_missing(gnu_dir: Path, uu_dir: Path) -> list[str]:
    """Return executable names present in gnu_dir/bin but missing from uu_dir/bin."""
    gnu_bins = {p.name for p in (gnu_dir / "bin").iterdir() if p.is_file() or p.is_symlink()}
    uu_bins = {p.name for p in (uu_dir / "bin").iterdir() if p.is_file() or p.is_symlink()}
    return sorted(gnu_bins - uu_bins)


def compare_outputs(
    gnu: subprocess.CompletedProcess[bytes],
    uu: subprocess.CompletedProcess[bytes],
    *,
    strict_stderr: bool = True,
) -> tuple[bool, str]:
    """Compare raw stdout bytes, exit codes, and stderr equality/class."""
    if gnu.returncode != uu.returncode:
        return False, f"rc gnu={gnu.returncode} uu={uu.returncode}"
    if gnu.stdout != uu.stdout:
        return False, f"stdout mismatch gnu_len={len(gnu.stdout)} uu_len={len(uu.stdout)}"
    if strict_stderr:
        if gnu.stderr != uu.stderr:
            return False, f"stderr mismatch gnu_len={len(gnu.stderr)} uu_len={len(uu.stderr)}"
    else:
        if bool(gnu.stderr) != bool(uu.stderr):
            return False, f"stderr presence mismatch gnu={bool(gnu.stderr)} uu={bool(uu.stderr)}"
    return True, "exact"


def compute_parity_bps(passed: int, total: int) -> int:
    if total <= 0:
        return 0
    clamped = min(passed, total)
    return (clamped * 10000) // total


def build_cases() -> list[tuple[str, str, Callable[[Toolchain, str, Path], tuple[bool, str]]]]:
    """Build deterministic differential compatibility cases across all 8 domains."""
    cases: list[tuple[str, str, Callable[[Toolchain, str, Path], tuple[bool, str]]]] = []

    def add_simple(
        domain: str,
        case_id: str,
        tier: str,
        tool: str,
        args: list[bytes | str],
        stdin_bytes: bytes = b"",
        strict_stderr: bool = True,
    ) -> None:
        def fn(tc: Toolchain, _unused: str, base: Path) -> tuple[bool, str]:
            gdir = base / "gnu"
            udir = base / "uu"
            gdir.mkdir()
            udir.mkdir()
            g = run_bin(tc.bin_path("gnu", tier, tool), args, cwd=gdir, stdin_bytes=stdin_bytes)
            u = run_bin(tc.bin_path("uu", tier, tool), args, cwd=udir, stdin_bytes=stdin_bytes)
            return compare_outputs(g, u, strict_stderr=strict_stderr)

        cases.append((domain, case_id, fn))

    # 1. systemd domain
    add_simple("systemd", "printf_format", "core", "printf", ["%s=%04d\\n", "unit", "7"])
    add_simple("systemd", "dirname_nested", "core", "dirname", ["/run/elysian/subhost/sock"])
    add_simple("systemd", "basename_suffix", "core", "basename", ["/etc/elysian/uutils.json", ".json"])
    add_simple("systemd", "true_rc", "core", "true", [])
    add_simple("systemd", "false_rc", "core", "false", [])
    add_simple("systemd", "uname_kernel", "core", "uname", ["-s"])
    add_simple("systemd", "id_uid", "core", "id", ["-u"])
    add_simple("systemd", "env_var", "core", "env", ["-i", "FOO=bar", "printenv", "FOO"])
    add_simple("systemd", "test_eq", "core", "test", ["42", "-eq", "42"])
    add_simple("systemd", "test_ne_fail", "core", "test", ["42", "-eq", "43"])

    def systemd_symlink(tc: Toolchain, _unused: str, base: Path) -> tuple[bool, str]:
        results = []
        for side in ("gnu", "uu"):
            d = base / side
            d.mkdir()
            target = d / "target.txt"
            target.write_bytes(b"ok\n")
            link = d / "link.txt"
            os.symlink("target.txt", link)
            dangling = d / "dangling.txt"
            os.symlink("missing.txt", dangling)
            r1 = run_bin(tc.bin_path(side, "core", "readlink"), ["link.txt"], cwd=d)
            r2 = run_bin(tc.bin_path(side, "core", "readlink"), ["-f", "link.txt"], cwd=d)
            r3 = run_bin(tc.bin_path(side, "core", "readlink"), ["dangling.txt"], cwd=d)
            r4 = run_bin(tc.bin_path(side, "core", "realpath"), ["link.txt"], cwd=d)
            r5 = run_bin(tc.bin_path(side, "core", "test"), ["-L", "dangling.txt"], cwd=d)
            r6 = run_bin(tc.bin_path(side, "core", "test"), ["-e", "dangling.txt"], cwd=d)
            norm = lambda b: b.replace(os.fsencode(d), b"<ROOT>")
            results.append(
                (
                    (r1.returncode, norm(r1.stdout), norm(r1.stderr)),
                    (r2.returncode, norm(r2.stdout), norm(r2.stderr)),
                    (r3.returncode, norm(r3.stdout), norm(r3.stderr)),
                    (r4.returncode, norm(r4.stdout), norm(r4.stderr)),
                    (r5.returncode, r5.stdout, r5.stderr),
                    (r6.returncode, r6.stdout, r6.stderr),
                )
            )
        if results[0] == results[1]:
            return True, "exact"
        return False, "symlink output mismatch"

    cases.append(("systemd", "symlink_and_dangling", systemd_symlink))

    # Error stderr class check (GNU vs uutils wording can differ on usage errors)
    add_simple("systemd", "readlink_missing_err", "core", "readlink", ["-e", "nonexistent"], strict_stderr=False)

    # 2. storage domain
    def storage_roundtrip(tc: Toolchain, _unused: str, base: Path) -> tuple[bool, str]:
        outs = []
        for side in ("gnu", "uu"):
            d = base / side
            d.mkdir()
            img = d / "disk.img"
            run_bin(tc.bin_path(side, "core", "truncate"), ["-s", "4096", "disk.img"], cwd=d)
            r_stat = run_bin(tc.bin_path(side, "core", "stat"), ["-c", "%s", "disk.img"], cwd=d)
            r_dd = run_bin(
                tc.bin_path(side, "core", "dd"),
                ["if=disk.img", "of=copy.img", "bs=512", "count=8", "status=none"],
                cwd=d,
            )
            r_cp = run_bin(tc.bin_path(side, "core", "cp"), ["-P", "copy.img", "copy2.img"], cwd=d)
            r_mv = run_bin(tc.bin_path(side, "core", "mv"), ["copy2.img", "moved.img"], cwd=d)
            r_size = run_bin(tc.bin_path(side, "core", "stat"), ["-c", "%s", "moved.img"], cwd=d)
            r_rm = run_bin(tc.bin_path(side, "core", "rm"), ["moved.img"], cwd=d)
            outs.append((r_stat.returncode, r_stat.stdout, r_dd.returncode, r_cp.returncode, r_mv.returncode, r_size.stdout, r_rm.returncode))
            assert img.exists()
        return (outs[0] == outs[1], "exact" if outs[0] == outs[1] else f"storage mismatch {outs[0]} vs {outs[1]}")

    cases.append(("storage", "truncate_dd_stat_cp_mv_rm", storage_roundtrip))

    def storage_non_utf8_filename(tc: Toolchain, _unused: str, base: Path) -> tuple[bool, str]:
        outs = []
        raw_name = b"bad\xffname.bin"
        for side in ("gnu", "uu"):
            d = base / side
            d.mkdir()
            fpath = os.fsencode(d) + b"/" + raw_name
            with open(fpath, "wb") as fh:
                fh.write(b"\xff\xfe\x00\x80\n")
            r_ls = run_bin(tc.bin_path(side, "core", "ls"), ["-1", raw_name], cwd=d)
            r_stat = run_bin(tc.bin_path(side, "core", "stat"), ["-c", "%s", raw_name], cwd=d)
            r_wc = run_bin(tc.bin_path(side, "core", "wc"), ["-c", raw_name], cwd=d)
            outs.append((r_ls.returncode, r_ls.stdout, r_stat.returncode, r_stat.stdout, r_wc.returncode, r_wc.stdout))
        return (outs[0] == outs[1], "exact" if outs[0] == outs[1] else f"non-utf8 filename mismatch {outs[0]} vs {outs[1]}")

    cases.append(("storage", "non_utf8_filename_bytes", storage_non_utf8_filename))

    def storage_non_utf8_cat(tc: Toolchain, _unused: str, base: Path) -> tuple[bool, str]:
        payload = b"\x00\xff\xfe\x80line\n\xc3\x28end"
        gdir = base / "gnu"
        udir = base / "uu"
        gdir.mkdir()
        udir.mkdir()
        g = run_bin(tc.bin_path("gnu", "core", "cat"), [], cwd=gdir, stdin_bytes=payload)
        u = run_bin(tc.bin_path("uu", "core", "cat"), [], cwd=udir, stdin_bytes=payload)
        return compare_outputs(g, u)

    cases.append(("storage", "non_utf8_cat_passthrough", storage_non_utf8_cat))

    # 3. dev domain
    add_simple("dev", "sort_numeric", "core", "sort", ["-n"], stdin_bytes=b"10\n2\n30\n1\n")
    add_simple("dev", "uniq_count", "core", "uniq", ["-c"], stdin_bytes=b"a\na\nb\nc\nc\nc\n")
    add_simple("dev", "cut_fields", "core", "cut", ["-d:", "-f1,3"], stdin_bytes=b"alpha:1:ok\nbeta:2:no\n")
    add_simple("dev", "tr_upper", "core", "tr", ["a-z", "A-Z"], stdin_bytes=b"elysian\n")
    add_simple("dev", "wc_lines_bytes", "core", "wc", ["-l", "-c"], stdin_bytes=b"one\ntwo\nthree\n")
    add_simple("dev", "head_bytes_non_utf8", "core", "head", ["-c", "4"], stdin_bytes=b"\xff\xfe\x00\x80extra")
    add_simple("dev", "tail_lines", "core", "tail", ["-n", "2"], stdin_bytes=b"a\nb\nc\nd\n")
    add_simple("dev", "seq_range", "core", "seq", ["1", "2", "9"])
    add_simple("dev", "expr_add", "core", "expr", ["19", "+", "23"])
    add_simple("dev", "nl_lines", "core", "nl", ["-ba"], stdin_bytes=b"x\ny\n")

    def dev_diff_cmp(tc: Toolchain, _unused: str, base: Path) -> tuple[bool, str]:
        outs = []
        for side in ("gnu", "uu"):
            d = base / side
            d.mkdir()
            (d / "a.txt").write_bytes(b"line1\nline2\nline3\n")
            (d / "b.txt").write_bytes(b"line1\nlineX\nline3\n")
            r_diff = run_bin(tc.bin_path(side, "diff", "diff"), ["-u", "a.txt", "b.txt"], cwd=d)
            r_cmp = run_bin(tc.bin_path(side, "diff", "cmp"), ["-s", "a.txt", "b.txt"], cwd=d)
            r_cmp_eq = run_bin(tc.bin_path(side, "diff", "cmp"), ["-s", "a.txt", "a.txt"], cwd=d)
            # Strip header timestamps that differ only by subsecond mtime
            diff_body = b"\n".join(r_diff.stdout.splitlines()[2:])
            outs.append((r_diff.returncode, diff_body, r_cmp.returncode, r_cmp_eq.returncode))
        return (outs[0] == outs[1], "exact" if outs[0] == outs[1] else f"diff/cmp mismatch {outs[0]} vs {outs[1]}")

    cases.append(("dev", "diff_unified_and_cmp", dev_diff_cmp))

    # 4. ci domain
    add_simple("ci", "sha256sum_stdin", "core", "sha256sum", [], stdin_bytes=b"elysian-ci-payload\n")
    add_simple("ci", "b2sum_stdin", "core", "b2sum", [], stdin_bytes=b"elysian-ci-payload\n")
    add_simple("ci", "cksum_stdin", "core", "cksum", [], stdin_bytes=b"elysian-ci-payload\n")
    add_simple("ci", "base64_encode", "core", "base64", ["-w", "0"], stdin_bytes=b"\x00\x01\x02\xff\xfe")
    add_simple("ci", "base32_encode", "core", "base32", ["-w", "0"], stdin_bytes=b"elysian")

    def ci_find_xargs(tc: Toolchain, _unused: str, base: Path) -> tuple[bool, str]:
        outs = []
        for side in ("gnu", "uu"):
            d = base / side
            (d / "sub").mkdir(parents=True)
            (d / "a.rs").write_bytes(b"fn a() {}\n")
            (d / "sub" / "b.rs").write_bytes(b"fn b() {}\n")
            (d / "c.txt").write_bytes(b"ignore\n")
            r_find = run_bin(tc.bin_path(side, "find", "find"), [".", "-name", "*.rs", "-print0"], cwd=d)
            r_xargs = run_bin(
                tc.bin_path(side, "find", "xargs"),
                ["-0", str(tc.bin_path(side, "core", "printf")), "%s\n"],
                cwd=d,
                stdin_bytes=b"a.rs\x00sub/b.rs\x00",
            )
            sorted_find = sorted(p for p in r_find.stdout.split(b"\x00") if p)
            outs.append((r_find.returncode, sorted_find, r_xargs.returncode, sorted(r_xargs.stdout.splitlines())))
        return (outs[0] == outs[1], "exact" if outs[0] == outs[1] else f"find/xargs mismatch {outs[0]} vs {outs[1]}")

    cases.append(("ci", "find_print0_and_xargs0", ci_find_xargs))

    # 5. crypto domain
    raw_crypto = b"\x00\x11\x22\xff\xfe\x80elysian-crypto-check\n"
    add_simple("crypto", "sha384sum_raw", "core", "sha384sum", [], stdin_bytes=raw_crypto)
    add_simple("crypto", "sha512sum_raw", "core", "sha512sum", [], stdin_bytes=raw_crypto)
    add_simple("crypto", "md5sum_raw", "core", "md5sum", [], stdin_bytes=raw_crypto)
    add_simple("crypto", "basenc_base16", "core", "basenc", ["--base16", "-w", "0"], stdin_bytes=b"\xde\xad\xbe\xef")
    add_simple("crypto", "od_hex", "core", "od", ["-An", "-tx1"], stdin_bytes=b"\x00\x7f\x80\xff")

    # 6. vcs domain
    def vcs_tree_ops(tc: Toolchain, _unused: str, base: Path) -> tuple[bool, str]:
        outs = []
        for side in ("gnu", "uu"):
            d = base / side
            (d / "repo" / "dir").mkdir(parents=True)
            (d / "repo" / "dir" / "f.txt").write_bytes(b"v1\n")
            os.symlink("dir/f.txt", d / "repo" / "head.txt")
            r_cp = run_bin(tc.bin_path(side, "core", "cp"), ["-r", "-P", "repo", "clone"], cwd=d)
            r_link = run_bin(tc.bin_path(side, "core", "readlink"), ["clone/head.txt"], cwd=d)
            r_real = run_bin(tc.bin_path(side, "core", "realpath"), ["clone/head.txt"], cwd=d)
            r_sort_z = run_bin(tc.bin_path(side, "core", "sort"), ["-z"], cwd=d, stdin_bytes=b"z\x00a\x00m\x00")
            norm = lambda b: b.replace(os.fsencode(d), b"<ROOT>")
            outs.append((r_cp.returncode, r_link.stdout, norm(r_real.stdout), r_sort_z.stdout))
        return (outs[0] == outs[1], "exact" if outs[0] == outs[1] else f"vcs mismatch {outs[0]} vs {outs[1]}")

    cases.append(("vcs", "tree_copy_symlink_sort_z", vcs_tree_ops))

    # 7. zfs domain
    add_simple("zfs", "numfmt_iec", "core", "numfmt", ["--to=iec-i"], stdin_bytes=b"1048576\n")
    add_simple("zfs", "numfmt_si", "core", "numfmt", ["--to=si"], stdin_bytes=b"1000000\n")

    def zfs_split_reassemble(tc: Toolchain, _unused: str, base: Path) -> tuple[bool, str]:
        outs = []
        payload = bytes(range(256)) * 8
        for side in ("gnu", "uu"):
            d = base / side
            d.mkdir()
            (d / "blob.bin").write_bytes(payload)
            r_split = run_bin(tc.bin_path(side, "core", "split"), ["-b", "512", "blob.bin", "part_"], cwd=d)
            parts = sorted(p.name for p in d.iterdir() if p.name.startswith("part_"))
            r_cat = run_bin(tc.bin_path(side, "core", "cat"), parts, cwd=d)
            r_hash = run_bin(tc.bin_path(side, "core", "sha256sum"), [], cwd=d, stdin_bytes=r_cat.stdout)
            outs.append((r_split.returncode, parts, r_cat.returncode, r_hash.stdout))
        return (outs[0] == outs[1], "exact" if outs[0] == outs[1] else f"zfs split mismatch")

    cases.append(("zfs", "split_cat_checksum_roundtrip", zfs_split_reassemble))

    # 8. elygit domain
    def elygit_object_stage(tc: Toolchain, _unused: str, base: Path) -> tuple[bool, str]:
        outs = []
        body = b"elygit-blob-payload\x00\xff\n"
        header = f"blob {len(body)}\0".encode("ascii")
        obj = header + body
        for side in ("gnu", "uu"):
            d = base / side
            d.mkdir()
            r_mk = run_bin(tc.bin_path(side, "core", "mkdir"), ["-p", "objects/ab"], cwd=d)
            r_sha1 = run_bin(tc.bin_path(side, "core", "sha1sum"), [], cwd=d, stdin_bytes=obj)
            r_sha256 = run_bin(tc.bin_path(side, "core", "sha256sum"), [], cwd=d, stdin_bytes=obj)
            (d / "objects" / "ab" / "tmp").write_bytes(obj)
            r_mv = run_bin(tc.bin_path(side, "core", "mv"), ["objects/ab/tmp", "objects/ab/obj"], cwd=d)
            r_stat = run_bin(tc.bin_path(side, "core", "stat"), ["-c", "%s", "objects/ab/obj"], cwd=d)
            outs.append((r_mk.returncode, r_sha1.stdout, r_sha256.stdout, r_mv.returncode, r_stat.stdout))
        return (outs[0] == outs[1], "exact" if outs[0] == outs[1] else "elygit stage mismatch")

    cases.append(("elygit", "object_hash_and_atomic_stage", elygit_object_stage))

    return cases


def run_suite(tc: Toolchain) -> dict[str, object]:
    """Execute all differential cases and return a deterministic baseline report."""
    for label, p in (
        ("gnu_core", tc.gnu_core),
        ("uu_core", tc.uu_core),
        ("gnu_find", tc.gnu_find),
        ("uu_find", tc.uu_find),
        ("gnu_diff", tc.gnu_diff),
        ("uu_diff", tc.uu_diff),
    ):
        if not is_valid_nix_store_dir(str(p)):
            raise ValueError(f"{label} is not a canonical Nix-store directory: {p}")

    case_results: list[dict[str, object]] = []
    passed = 0
    failed = 0
    per_domain: dict[str, dict[str, int]] = {d: {"passed": 0, "failed": 0} for d in DOMAINS}

    with tempfile.TemporaryDirectory(prefix="elysian-uutils-compat-") as td:
        sandbox = Path(td)
        for domain, case_id, fn in build_cases():
            case_dir = sandbox / f"{domain}__{case_id}"
            case_dir.mkdir()
            ok, reason = fn(tc, case_id, case_dir)
            if not ensure_confined(sandbox, case_dir):
                ok = False
                reason = "symlink escape outside sandbox"
            case_results.append(
                {
                    "domain": domain,
                    "id": case_id,
                    "status": "pass" if ok else "fail",
                    "detail": reason,
                }
            )
            if ok:
                passed += 1
                per_domain[domain]["passed"] += 1
            else:
                failed += 1
                per_domain[domain]["failed"] += 1

    missing_core = discover_missing(tc.gnu_core, tc.uu_core)
    missing_find = discover_missing(tc.gnu_find, tc.uu_find)
    missing_diff = discover_missing(tc.gnu_diff, tc.uu_diff)
    total = passed + failed
    return {
        "schema": SCHEMA,
        "toolchains": {
            "gnu_coreutils": tc.gnu_core.name,
            "uutils_coreutils": tc.uu_core.name,
            "gnu_findutils": tc.gnu_find.name,
            "uutils_findutils": tc.uu_find.name,
            "gnu_diffutils": tc.gnu_diff.name,
            "uutils_diffutils": tc.uu_diff.name,
        },
        "summary": {
            "total_cases": total,
            "passed_cases": passed,
            "failed_cases": failed,
            "parity_bps": compute_parity_bps(passed, total),
            "missing_binaries_count": len(missing_core) + len(missing_find) + len(missing_diff),
        },
        "missing_binaries_fallback_required": {
            "coreutils": missing_core,
            "findutils": missing_find,
            "diffutils": missing_diff,
        },
        "domains": per_domain,
        "cases": case_results,
    }


def check_against_baseline(report: dict[str, object], baseline: dict[str, object]) -> list[str]:
    """Fail closed if any baseline-passing case regresses or parity_bps drops."""
    errs: list[str] = []
    b_sum = baseline["summary"]
    c_sum = report["summary"]
    assert isinstance(b_sum, dict) and isinstance(c_sum, dict)
    if c_sum["parity_bps"] < b_sum["parity_bps"]:
        errs.append(f"parity_bps regressed: {c_sum['parity_bps']} < {b_sum['parity_bps']}")
    if c_sum["passed_cases"] < b_sum["passed_cases"]:
        errs.append(f"passed_cases regressed: {c_sum['passed_cases']} < {b_sum['passed_cases']}")
    base_pass = {
        (c["domain"], c["id"])
        for c in baseline.get("cases", [])  # type: ignore[union-attr]
        if c.get("status") == "pass"
    }
    curr_status = {
        (c["domain"], c["id"]): c.get("status")
        for c in report.get("cases", [])  # type: ignore[union-attr]
    }
    for key in sorted(base_pass):
        if curr_status.get(key) != "pass":
            errs.append(f"case regressed: {key[0]}::{key[1]} -> {curr_status.get(key)}")
    return errs


def run_self_test() -> int:
    assert is_valid_nix_store_dir(DEFAULT_UU_CORE)
    assert not is_valid_nix_store_dir("/usr/bin")
    assert not is_valid_nix_store_dir("/nix/store/../evil")
    assert not is_valid_nix_store_dir("/nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-bad")
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        inside = root / "inner"
        inside.mkdir()
        good = inside / "ok.txt"
        good.write_bytes(b"ok")
        assert ensure_confined(root, good)
        assert read_confined_bytes(root, Path("inner/ok.txt")) == b"ok"
        esc = inside / "esc"
        os.symlink("/etc/passwd", esc)
        assert not ensure_confined(root, esc)
    base = {
        "summary": {"parity_bps": 10000, "passed_cases": 2},
        "cases": [
            {"domain": "systemd", "id": "a", "status": "pass"},
            {"domain": "dev", "id": "b", "status": "pass"},
        ],
    }
    reg = {
        "summary": {"parity_bps": 5000, "passed_cases": 1},
        "cases": [
            {"domain": "systemd", "id": "a", "status": "pass"},
            {"domain": "dev", "id": "b", "status": "fail"},
        ],
    }
    errs = check_against_baseline(reg, base)
    assert len(errs) == 3, errs
    assert not check_against_baseline(base, base)
    print("self-test OK: store_guard=true symlink_escape_blocked=true regression_check=true")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run differential GNU vs uutils compatibility suite")
    ap.add_argument("--gnu-coreutils", default=DEFAULT_GNU_CORE)
    ap.add_argument("--uu-coreutils", default=DEFAULT_UU_CORE)
    ap.add_argument("--gnu-findutils", default=DEFAULT_GNU_FIND)
    ap.add_argument("--uu-findutils", default=DEFAULT_UU_FIND)
    ap.add_argument("--gnu-diffutils", default=DEFAULT_GNU_DIFF)
    ap.add_argument("--uu-diffutils", default=DEFAULT_UU_DIFF)
    ap.add_argument("--write-baseline", help="Write JSON baseline report to PATH")
    ap.add_argument("--baseline", help="Compare live run against baseline JSON (fail closed on regression)")
    ap.add_argument("--self-test", action="store_true", help="Run offline guard and regression self-tests")
    args = ap.parse_args(argv)

    if args.self_test:
        return run_self_test()

    tc = Toolchain(
        gnu_core=Path(args.gnu_coreutils),
        uu_core=Path(args.uu_coreutils),
        gnu_find=Path(args.gnu_findutils),
        uu_find=Path(args.uu_findutils),
        gnu_diff=Path(args.gnu_diffutils),
        uu_diff=Path(args.uu_diffutils),
    )
    report = run_suite(tc)

    if args.write_baseline:
        out_path = Path(args.write_baseline)
        out_path.write_text(json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8")

    summary = report["summary"]
    assert isinstance(summary, dict)
    print(
        f"uutils-compat: total={summary['total_cases']} passed={summary['passed_cases']} "
        f"failed={summary['failed_cases']} parity_bps={summary['parity_bps']} "
        f"missing_binaries={summary['missing_binaries_count']}"
    )

    if args.baseline:
        base_data = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
        errs = check_against_baseline(report, base_data)
        if errs:
            for err in errs:
                print(f"REGRESSION: {err}", file=sys.stderr)
            return 1
        print("baseline check: PASS (non-regressing)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
