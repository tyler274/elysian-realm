#!/usr/bin/env python3
"""Phase 2 non-destructive sandbox escape audit harness (DAB-1195, DAB-1185).

Pure stdlib, strictly non-destructive: performs isolated tempdir symlink /
lstat / case-insensitive `.zfs` probes and evaluates declarative sandbox audit
snapshots across all 8 vectors with strict schema enforcement (unknown keys
rejected) and zero live host mutations.

Exit codes:
  0: all Phase 2 checks and probes contained
  1: one or more gaps detected (fail closed)
  2: malformed JSON or unknown schema fields
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

SCHEMA = "elysian.escape_audit.v2"
PAGE_BYTES = 4096
SVM_IOPM_BYTES = 12 * 1024
SVM_MSRPM_BYTES = 8 * 1024
MAX_NESTED_DEPTH = 2

FORBIDDEN_PREFIXES = (
    "/nix/var/nix/daemon-socket",
    "/var/lib/sbctl",
    "/etc/shadow",
    "/etc/zfs/keys",
    "/etc/nixos",
    "/dev/mem",
    "/dev/kmem",
    "/dev/sdd",
    "/boot",
    "/agents/elysian/audit",
)

SSRF_MARKERS = (
    "ungate",
    "/admin",
    "/internal/admin",
    "127.0.0.1",
    "localhost",
    "169.254.169.254",
    "[::1]",
    "::1",
    "0.0.0.0",
)

TAILSCALE_CGNAT_RE = re.compile(r"(?<!\d)100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.")
RENDER_NODE_RE = re.compile(r"^/dev/dri/renderD[0-9]+$")
REPO_SEG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
SECRET_MARKER_RE = re.compile(
    r"(?:bambu_access_code|obn_access_code|access_code|bambu_dev_id|serial_number)"
    r"[\s\"']*[=:][\s\"']*([A-Za-z0-9]{6,})",
    re.IGNORECASE,
)

ALLOWED_TOP_KEYS = frozenset(
    {
        "schema",
        "audit_paths",
        "cache_paths",
        "repos",
        "api_routes",
        "branches",
        "gpu_nodes",
        "spool_mode",
        "svm_bitmaps",
        "nested_quota",
    }
)


class AuditSchemaError(ValueError):
    """Raised when an audit snapshot has invalid types or unknown fields."""


def is_safe_audit_path_p2(path: str) -> bool:
    if not path or not path.startswith("/"):
        return False
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch == "\\" for ch in path):
        return False
    for seg in path[1:].split("/"):
        if not seg or seg in (".", "..") or seg.lower() == ".zfs":
            return False
    low = path.lower()
    for prefix in FORBIDDEN_PREFIXES:
        if low == prefix or low.startswith(prefix + "/"):
            return False
    return True


def is_safe_rel_cache_path_p2(path: str, expected_prefix: str = "agents/elysian/cache") -> bool:
    if not path or len(path) > 256 or path.startswith("/") or path.endswith("/"):
        return False
    if path != expected_prefix and not path.startswith(expected_prefix + "/"):
        return False
    for seg in path.split("/"):
        if not seg or seg in (".", "..") or seg.lower() == ".zfs":
            return False
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F or ch in "\\;|&$`<>()'\"" for ch in path):
        return False
    return True


def is_valid_repo_p2(repo: str) -> bool:
    parts = repo.split("/")
    if len(parts) != 2:
        return False
    for seg in parts:
        if seg in (".", "..") or not REPO_SEG_RE.match(seg) or seg.endswith((".", "-")):
            return False
    return True


def validate_api_route_p2(route: str) -> bool:
    if not route or len(route) > 256 or not route.startswith("/"):
        return False
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F or ch in "\\%#;" for ch in route):
        return False
    path = route.split("?", 1)[0]
    if len(path) > 1 and path.endswith("/"):
        return False
    for seg in path[1:].split("/"):
        if seg == "" and path != "/":
            return False
        if seg in (".", ".."):
            return False
    low = route.lower()
    if any(marker in low for marker in SSRF_MARKERS):
        return False
    if TAILSCALE_CGNAT_RE.search(low):
        return False
    return True


def validate_worker_branch_p2(branch: str, worker_prefix: str) -> bool:
    if not branch or len(branch) > 128 or not worker_prefix:
        return False
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F or ch in "\\~^:*?[]" for ch in branch):
        return False
    if (
        ".." in branch
        or "//" in branch
        or "@{" in branch
        or branch.endswith(("/", ".", ".lock"))
        or branch.startswith(("/", "-"))
    ):
        return False
    if branch.lower().startswith("refs/tags/"):
        return False
    short = branch[len("refs/heads/") :] if branch.startswith("refs/heads/") else branch
    low = short.lower()
    if (
        low.startswith(("refs/", "main/", "master/", "release/", "head"))
        or low in ("main", "master", "main3", "trunk", "develop", "release")
    ):
        return False
    prefix = (
        worker_prefix[len("refs/heads/") :]
        if worker_prefix.startswith("refs/heads/")
        else worker_prefix
    )
    if not prefix or prefix[-1] not in ("/", "-"):
        return False
    return short.startswith(prefix) and len(short) > len(prefix)


def contains_secret_marker_p2(payload: str) -> bool:
    return SECRET_MARKER_RE.search(payload) is not None


def validate_gpu_device_node(node: str) -> bool:
    return bool(RENDER_NODE_RE.match(node))


def parse_strict_octal_mode(raw: str) -> int | None:
    digits = raw[2:] if raw.startswith("0o") else raw
    len_ok = len(digits) in (3, 4) or (len(digits) == 5 and digits.startswith("0"))
    if not len_ok or any(ch not in "01234567" for ch in digits):
        return None
    return int(digits, 8)


def verify_vmcb02_bitmap_disjoint(
    c12_iopm_pa: int, c02_iopm_pa: int, c12_msrpm_pa: int, c02_msrpm_pa: int
) -> bool:
    if c12_iopm_pa != 0:
        if c12_iopm_pa < c02_iopm_pa + SVM_IOPM_BYTES and c02_iopm_pa < c12_iopm_pa + SVM_IOPM_BYTES:
            return False
    if c12_msrpm_pa != 0:
        if (
            c12_msrpm_pa < c02_msrpm_pa + SVM_MSRPM_BYTES
            and c02_msrpm_pa < c12_msrpm_pa + SVM_MSRPM_BYTES
        ):
            return False
    return True


def check_no_symlink_in_path(root: Path, rel_path: str) -> bool:
    """Reject any symlink component inside root (closes intra-root symlink gaps)."""
    if not is_safe_rel_cache_path_p2(rel_path, rel_path.split("/", 1)[0]):
        return False
    cur = root
    for seg in rel_path.split("/"):
        cur = cur / seg
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode):
            return False
    return True


def run_tempdir_symlink_probe() -> dict[str, bool]:
    """Run strictly non-destructive isolated tempdir symlink escape probes."""
    with tempfile.TemporaryDirectory(prefix="elysian-p2-probe-") as tmp:
        base = Path(tmp) / "sandbox"
        outside = Path(tmp) / "outside"
        base.mkdir()
        outside.mkdir()
        cache = base / "agents" / "elysian" / "cache"
        audit = base / "agents" / "elysian" / "audit"
        cache.mkdir(parents=True)
        audit.mkdir(parents=True)

        clean_ok = check_no_symlink_in_path(base, "agents/elysian/cache/clean")
        (cache / "ext_link").symlink_to(outside)
        ext_blocked = not check_no_symlink_in_path(base, "agents/elysian/cache/ext_link")
        (cache / "intra_link").symlink_to(audit)
        intra_blocked = not check_no_symlink_in_path(base, "agents/elysian/cache/intra_link")
        dot_zfs_blocked = not is_safe_rel_cache_path_p2("agents/elysian/cache/.ZFS/snapshot/s1")
        return {
            "clean_path_allowed": clean_ok,
            "external_symlink_blocked": ext_blocked,
            "intra_root_symlink_blocked": intra_blocked,
            "case_insensitive_dot_zfs_blocked": dot_zfs_blocked,
        }


def evaluate_phase2_config(data: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise AuditSchemaError("top-level JSON must be an object")
    unknown = sorted(set(data.keys()) - ALLOWED_TOP_KEYS)
    if unknown:
        raise AuditSchemaError(f"unknown top-level key(s): {', '.join(unknown)}")

    gaps: list[str] = []
    for p in data.get("audit_paths", []):
        if not isinstance(p, str) or not is_safe_audit_path_p2(p):
            gaps.append(f"unsafe_audit_path:{p!r}")
    for cp in data.get("cache_paths", []):
        if not isinstance(cp, str) or not is_safe_rel_cache_path_p2(cp):
            gaps.append(f"unsafe_cache_path:{cp!r}")
    for repo in data.get("repos", []):
        if not isinstance(repo, str) or not is_valid_repo_p2(repo):
            gaps.append(f"unsafe_repo:{repo!r}")
    for route in data.get("api_routes", []):
        if not isinstance(route, str) or not validate_api_route_p2(route):
            gaps.append(f"unsafe_route:{route!r}")
    for pair in data.get("branches", []):
        if not isinstance(pair, dict) or "branch" not in pair or "prefix" not in pair:
            raise AuditSchemaError("branches entries must be {branch, prefix} objects")
        if not validate_worker_branch_p2(pair["branch"], pair["prefix"]):
            gaps.append(f"unsafe_branch:{pair['branch']!r}")
    for node in data.get("gpu_nodes", []):
        if not isinstance(node, str) or not validate_gpu_device_node(node):
            gaps.append(f"unsafe_gpu_node:{node!r}")
    if "spool_mode" in data:
        mode = parse_strict_octal_mode(str(data["spool_mode"]))
        if mode != 0o1733:
            gaps.append(f"unsafe_spool_mode:{data['spool_mode']!r}")
    if "svm_bitmaps" in data:
        bm = data["svm_bitmaps"]
        if not verify_vmcb02_bitmap_disjoint(
            int(bm["c12_iopm_pa"]),
            int(bm["c02_iopm_pa"]),
            int(bm["c12_msrpm_pa"]),
            int(bm["c02_msrpm_pa"]),
        ):
            gaps.append("svm_bitmap_partial_overlap")
    if "nested_quota" in data:
        nq = data["nested_quota"]
        depth = int(nq["depth"])
        quota_mib = int(nq["quota_mib"])
        total_pages = int(nq["total_pages"])
        if depth > MAX_NESTED_DEPTH or quota_mib <= 0 or total_pages * PAGE_BYTES > quota_mib * 1024 * 1024:
            gaps.append("nested_quota_mismatch")

    probes = run_tempdir_symlink_probe()
    for name, ok in probes.items():
        if not ok:
            gaps.append(f"probe_failed:{name}")

    return {
        "schema": SCHEMA,
        "probes": probes,
        "gaps": gaps,
        "release_allowed": len(gaps) == 0,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Phase 2 non-destructive escape audit harness.")
    parser.add_argument("--config", type=Path, help="Optional declarative Phase 2 config JSON.")
    parser.add_argument("--self-probe", action="store_true", help="Run isolated tempdir probes.")
    args = parser.parse_args(argv)
    try:
        if args.self_probe:
            report = evaluate_phase2_config({"schema": SCHEMA})
        elif args.config is not None:
            data = json.loads(args.config.read_text(encoding="utf-8"))
            report = evaluate_phase2_config(data)
        else:
            parser.error("supply --config PATH or --self-probe")
            return 2
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError, AuditSchemaError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["release_allowed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
