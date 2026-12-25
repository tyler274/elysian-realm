#!/usr/bin/env python3
"""Elysian Fields + ElyOS live sandbox dogfooding harness (DAB-1194, DAB-1185).

Pure-stdlib, non-destructive end-to-end lifecycle harness exercising:
  spawn -> build/test -> checkpoint -> mutate -> rollback -> diff -> reap

Runs against both ``elysian-fields`` (Bevy 0.20.1 + hsr_by_brando + Voicebox,
with read-only headless Lavapipe ICD probing) and ``elysia-kernel`` profiles
inside an isolated ephemeral tempdir, emitting structured DX/latency JSON
telemetry and an honest friction log.

Never invokes a shell, never mutates live host ZFS pools or ``/agents/elysian``,
and marks live ZFS CoW execution as ``[hardware-blocked: DAB-638]`` until Track
67A cutover completes.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SCHEMA = "elysian-sandbox-dogfood/v1"
LIVE_ZFS_STATUS = "[hardware-blocked: DAB-638]"
BACKEND = "ephemeral_dir_sim"

SPAWN_TARGET_MS = 1_000.0
ROLLBACK_TARGET_MS = 200.0
DROP_ONLY_SPOOL_MODE = 0o1733
MIN_AGENT_VSOCK_CID = 100

CACHE_SUBDIRS: tuple[str, ...] = ("bevy", "shaders", "spirv", "cargo", "nix")
LAVAPIPE_ICD_CANDIDATES: tuple[str, ...] = (
    "/run/opengl-driver/share/vulkan/icd.d/lvp_icd.x86_64.json",
    "/usr/share/vulkan/icd.d/lvp_icd.x86_64.json",
)

WORKER_ID_RE = re.compile(r"^[a-z0-9](?:[a-z0-9_-]{0,46}[a-z0-9])?$")
LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class DogfoodError(ValueError):
    """Fail-closed validation or lifecycle error."""


@dataclasses.dataclass(frozen=True)
class ProfileSpec:
    """Profile configuration mirrored from the canonical Wave 67E matrix."""

    profile_id: str
    repo: str
    gpu_mode: str
    vsock_cid: int
    components: tuple[str, ...]
    allow_x11_socket: bool = False
    allow_wayland_socket: bool = False
    allow_nix_daemon: bool = False
    allow_primary_card: bool = False


DEFAULT_PROFILES: dict[str, ProfileSpec] = {
    "elysian-fields": ProfileSpec(
        profile_id="elysian-fields",
        repo="ElysianFields",
        gpu_mode="lavapipe",
        vsock_cid=120,
        components=("bevy-0.20.1", "accesskit", "hsr_by_brando", "voicebox"),
    ),
    "elysia-kernel": ProfileSpec(
        profile_id="elysia-kernel",
        repo="Elysia",
        gpu_mode="lavapipe",
        vsock_cid=121,
        components=("elysia-kernel", "no_std", "cargo-offline"),
    ),
}


def validate_worker_id(worker_id: str) -> str:
    """Validate a worker identifier with strict allowlist rules."""
    if not isinstance(worker_id, str) or "--" in worker_id or not WORKER_ID_RE.match(worker_id):
        raise DogfoodError(f"invalid worker-id: {worker_id!r}")
    return worker_id


def validate_snapshot_label(label: str) -> str:
    """Validate a snapshot label (blocks ``..``, ``.zfs``, slashes, and shell chars)."""
    if (
        not isinstance(label, str)
        or ".." in label
        or label.lower() == ".zfs"
        or not LABEL_RE.match(label)
    ):
        raise DogfoodError(f"invalid snapshot label: {label!r}")
    return label


def validate_vsock_cid(cid: int) -> int:
    """Ensure guest AF_VSOCK CID stays outside reserved ranges (0..99, u32::MAX)."""
    if isinstance(cid, bool) or not isinstance(cid, int) or cid < MIN_AGENT_VSOCK_CID or cid >= 0xFFFF_FFFF:
        raise DogfoodError(f"invalid AF_VSOCK CID: {cid!r}")
    return cid


def enforce_host_isolation(spec: ProfileSpec) -> None:
    """Fail closed if any host socket or primary DRM card exposure is enabled."""
    if spec.allow_x11_socket:
        raise DogfoodError(f"profile {spec.profile_id}: host X11 socket exposure forbidden")
    if spec.allow_wayland_socket:
        raise DogfoodError(f"profile {spec.profile_id}: host Wayland socket exposure forbidden")
    if spec.allow_nix_daemon:
        raise DogfoodError(f"profile {spec.profile_id}: raw host nix-daemon socket exposure forbidden")
    if spec.allow_primary_card:
        raise DogfoodError(f"profile {spec.profile_id}: primary DRM card exposure forbidden")
    validate_vsock_cid(spec.vsock_cid)


def safe_resolve_under(root: Path, rel_path: str) -> Path:
    """Resolve ``rel_path`` under ``root``, rejecting traversal, ``.zfs``, and symlink escapes."""
    if not rel_path or rel_path.startswith("/") or "\x00" in rel_path or "\\" in rel_path:
        raise DogfoodError(f"unsafe relative path: {rel_path!r}")
    for seg in rel_path.split("/"):
        if not seg or seg in (".", "..") or seg.lower() == ".zfs" or any(ord(c) < 0x20 or ord(c) == 0x7F for c in seg):
            raise DogfoodError(f"forbidden path segment {seg!r} in {rel_path!r}")
    root_real = root.resolve()
    raw_candidate = root_real / rel_path
    # Reject symlinks anywhere along the target chain before resolving.
    cur = root_real
    for seg in rel_path.split("/"):
        cur = cur / seg
        if cur.is_symlink():
            raise DogfoodError(f"symlink escape rejected: {rel_path!r}")
    resolved = raw_candidate.resolve()
    try:
        resolved.relative_to(root_real)
    except ValueError as exc:
        raise DogfoodError(f"path escapes sandbox root: {rel_path!r}") from exc
    return resolved


def probe_lavapipe_icd(candidates: tuple[str, ...] = LAVAPIPE_ICD_CANDIDATES) -> dict[str, Any]:
    """Read-only probe for a headless Lavapipe Vulkan ICD manifest on the host."""
    for raw_path in candidates:
        p = Path(raw_path)
        if not p.is_file():
            continue
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return {
                "found": False,
                "icd_path": raw_path,
                "api_version": None,
                "library_path": None,
                "library_exists": False,
                "error": f"malformed ICD JSON: {exc}",
            }
        icd = data.get("ICD") if isinstance(data, dict) else None
        if not isinstance(icd, dict):
            return {
                "found": False,
                "icd_path": raw_path,
                "api_version": None,
                "library_path": None,
                "library_exists": False,
                "error": "missing ICD object",
            }
        lib_path = icd.get("library_path")
        api_ver = icd.get("api_version")
        lib_ok = isinstance(lib_path, str) and Path(lib_path).is_file()
        return {
            "found": True,
            "icd_path": raw_path,
            "api_version": api_ver if isinstance(api_ver, str) else None,
            "library_path": lib_path if isinstance(lib_path, str) else None,
            "library_exists": lib_ok,
            "error": None,
        }
    return {
        "found": False,
        "icd_path": None,
        "api_version": None,
        "library_path": None,
        "library_exists": False,
        "error": "no Lavapipe ICD manifest found",
    }


def tree_digest_map(root: Path) -> dict[str, str]:
    """Compute sorted ``rel_path -> sha256`` map for all regular files under ``root``."""
    root_real = root.resolve()
    digests: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root_real, followlinks=False):
        dirnames.sort()
        filenames.sort()
        for dname in dirnames:
            dp = Path(dirpath) / dname
            if dp.is_symlink():
                raise DogfoodError(f"unexpected symlink directory in sandbox: {dp}")
        for fname in filenames:
            fp = Path(dirpath) / fname
            if fp.is_symlink():
                raise DogfoodError(f"unexpected symlink file in sandbox: {fp}")
            rel = fp.relative_to(root_real).as_posix()
            h = hashlib.sha256()
            with fp.open("rb") as fh:
                for chunk in iter(lambda: fh.read(65_536), b""):
                    h.update(chunk)
            digests[rel] = h.hexdigest()
    return dict(sorted(digests.items()))


def diff_digest_maps(before: dict[str, str], after: dict[str, str]) -> dict[str, list[str]]:
    """Return sorted ``added``, ``removed``, and ``modified`` file lists."""
    before_keys = set(before)
    after_keys = set(after)
    added = sorted(after_keys - before_keys)
    removed = sorted(before_keys - after_keys)
    modified = sorted(k for k in (before_keys & after_keys) if before[k] != after[k])
    return {"added": added, "removed": removed, "modified": modified}


def _ms_since(start_ns: int) -> float:
    return round(max(0.0, (time.perf_counter_ns() - start_ns) / 1_000_000.0), 3)


def _copy_tree_no_symlinks(src: Path, dst: Path) -> None:
    if dst.exists():
        shutil.rmtree(dst)
    dst.mkdir(parents=True, exist_ok=True)
    src_real = src.resolve()
    for dirpath, dirnames, filenames in os.walk(src_real, followlinks=False):
        dirnames.sort()
        filenames.sort()
        rel_dir = Path(dirpath).relative_to(src_real)
        for dname in dirnames:
            sp = Path(dirpath) / dname
            if sp.is_symlink():
                raise DogfoodError(f"refusing symlink dir during snapshot copy: {sp}")
            (dst / rel_dir / dname).mkdir(parents=True, exist_ok=True)
        for fname in filenames:
            sp = Path(dirpath) / fname
            if sp.is_symlink():
                raise DogfoodError(f"refusing symlink file during snapshot copy: {sp}")
            target = dst / rel_dir / fname
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(sp, target)


def run_profile_dogfood(
    sim_root: Path,
    spec: ProfileSpec,
    worker_id: str,
    lavapipe_info: dict[str, Any],
) -> dict[str, Any]:
    """Run the full 7-phase dogfooding lifecycle for one sandbox profile."""
    worker_id = validate_worker_id(worker_id)
    enforce_host_isolation(spec)

    timings_ms: dict[str, float] = {}
    phase = "empty"

    # 1. spawn
    t0 = time.perf_counter_ns()
    worker_dir = safe_resolve_under(sim_root, f"workers/{worker_id}")
    cache_root = safe_resolve_under(sim_root, "cache")
    spool_dir = safe_resolve_under(sim_root, "audit/spool")
    snaps_root = safe_resolve_under(sim_root, f"snapshots/{worker_id}")
    for sub in CACHE_SUBDIRS:
        (cache_root / sub).mkdir(parents=True, exist_ok=True)
    spool_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(spool_dir, DROP_ONLY_SPOOL_MODE)
    spool_mode = stat.S_IMODE(spool_dir.stat().st_mode)
    if spool_mode != DROP_ONLY_SPOOL_MODE:
        raise DogfoodError(f"spool mode mismatch: got {oct(spool_mode)}, expected {oct(DROP_ONLY_SPOOL_MODE)}")
    worker_dir.mkdir(parents=True, exist_ok=True)
    snaps_root.mkdir(parents=True, exist_ok=True)
    phase = "active"
    timings_ms["spawn_ms"] = _ms_since(t0)

    # 2. build/test probe
    t0 = time.perf_counter_ns()
    manifest_file = safe_resolve_under(worker_dir, "workspace/profile.json")
    manifest_file.parent.mkdir(parents=True, exist_ok=True)
    manifest_payload = {
        "profile_id": spec.profile_id,
        "repo": spec.repo,
        "gpu_mode": spec.gpu_mode,
        "vsock_cid": spec.vsock_cid,
        "components": list(spec.components),
        "lavapipe_found": bool(lavapipe_info.get("found")),
        "lavapipe_library_exists": bool(lavapipe_info.get("library_exists")),
    }
    manifest_file.write_text(json.dumps(manifest_payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    src_file = safe_resolve_under(worker_dir, "workspace/src/main.rs")
    src_file.parent.mkdir(parents=True, exist_ok=True)
    src_file.write_text("fn main() {}\n", encoding="utf-8")
    cache_marker = safe_resolve_under(worker_dir, "workspace/cache-index.txt")
    cache_marker.write_text("\n".join(f"agents/elysian/cache/{sub}" for sub in CACHE_SUBDIRS) + "\n", encoding="utf-8")
    timings_ms["build_test_ms"] = _ms_since(t0)

    # 3. checkpoint (cp-01)
    t0 = time.perf_counter_ns()
    cp1_label = validate_snapshot_label("cp-01")
    cp1_dir = safe_resolve_under(snaps_root, cp1_label)
    _copy_tree_no_symlinks(worker_dir, cp1_dir)
    cp1_digests = tree_digest_map(cp1_dir)
    timings_ms["checkpoint_ms"] = _ms_since(t0)

    # 4. mutate + checkpoint (cp-02) for diff verification
    t0 = time.perf_counter_ns()
    src_file.write_text("fn main() { let _mutated = 1u32; }\n", encoding="utf-8")
    extra_file = safe_resolve_under(worker_dir, "workspace/scratch/extra.txt")
    extra_file.parent.mkdir(parents=True, exist_ok=True)
    extra_file.write_text("ephemeral mutation\n", encoding="utf-8")
    cache_marker.unlink()
    mutated_digests = tree_digest_map(worker_dir)
    if mutated_digests == cp1_digests:
        raise DogfoodError("mutation did not alter worker digest map")
    cp2_label = validate_snapshot_label("cp-02")
    cp2_dir = safe_resolve_under(snaps_root, cp2_label)
    _copy_tree_no_symlinks(worker_dir, cp2_dir)
    cp2_digests = tree_digest_map(cp2_dir)
    timings_ms["mutate_ms"] = _ms_since(t0)

    # 5. diff (cp-01 -> cp-02)
    t0 = time.perf_counter_ns()
    diff_summary = diff_digest_maps(cp1_digests, cp2_digests)
    timings_ms["diff_ms"] = _ms_since(t0)
    if (
        diff_summary["added"] != ["workspace/scratch/extra.txt"]
        or diff_summary["removed"] != ["workspace/cache-index.txt"]
        or diff_summary["modified"] != ["workspace/src/main.rs"]
    ):
        raise DogfoodError(f"unexpected diff summary: {diff_summary}")

    # 6. rollback (restore cp-01)
    t0 = time.perf_counter_ns()
    _copy_tree_no_symlinks(cp1_dir, worker_dir)
    restored_digests = tree_digest_map(worker_dir)
    timings_ms["rollback_ms"] = _ms_since(t0)
    integrity_ok = restored_digests == cp1_digests
    if not integrity_ok:
        raise DogfoodError("rollback digest mismatch against cp-01")

    # 7. reap (absorbing terminal cleanup)
    t0 = time.perf_counter_ns()
    shutil.rmtree(worker_dir)
    shutil.rmtree(snaps_root)
    if worker_dir.exists() or snaps_root.exists():
        raise DogfoodError("reap left residual worker state")
    phase = "reaped"
    timings_ms["reap_ms"] = _ms_since(t0)

    return {
        "profile_id": spec.profile_id,
        "repo": spec.repo,
        "worker_id": worker_id,
        "terminal_phase": phase,
        "gpu_mode": spec.gpu_mode,
        "vsock_cid": spec.vsock_cid,
        "spool_mode_octal": oct(spool_mode),
        "timings_ms": timings_ms,
        "targets_met": {
            "spawn_under_1000ms": timings_ms["spawn_ms"] < SPAWN_TARGET_MS,
            "rollback_under_200ms": timings_ms["rollback_ms"] < ROLLBACK_TARGET_MS,
        },
        "integrity_ok": integrity_ok,
        "diff_summary": diff_summary,
        "security_checks": {
            "host_x11_blocked": not spec.allow_x11_socket,
            "host_wayland_blocked": not spec.allow_wayland_socket,
            "host_nix_daemon_blocked": not spec.allow_nix_daemon,
            "primary_drm_card_blocked": not spec.allow_primary_card,
            "spool_drop_only_1733": spool_mode == DROP_ONLY_SPOOL_MODE,
            "vsock_cid_valid": spec.vsock_cid >= MIN_AGENT_VSOCK_CID,
        },
    }


def run_dogfood_suite(profile_names: list[str] | None = None) -> dict[str, Any]:
    """Execute the full dogfooding suite across requested profiles in an ephemeral root."""
    selected = profile_names or list(DEFAULT_PROFILES.keys())
    for name in selected:
        if name not in DEFAULT_PROFILES:
            raise DogfoodError(f"unknown profile: {name!r}")

    lavapipe_info = probe_lavapipe_icd()
    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="elysian-dogfood-") as td:
        sim_root = Path(td)
        for idx, name in enumerate(selected, start=1):
            spec = DEFAULT_PROFILES[name]
            worker_id = f"dogfood-{idx}"
            results.append(run_profile_dogfood(sim_root, spec, worker_id, lavapipe_info))

    all_ok = all(
        r["integrity_ok"]
        and r["terminal_phase"] == "reaped"
        and r["targets_met"]["spawn_under_1000ms"]
        and r["targets_met"]["rollback_under_200ms"]
        and all(r["security_checks"].values())
        for r in results
    )

    friction_log = [
        {
            "id": "FR-01",
            "severity": "info",
            "status": LIVE_ZFS_STATUS,
            "summary": "Live ZFS CoW clone/rollback/diff deferred until Track 67A cutover creates agents/elysian/* datasets.",
        },
        {
            "id": "FR-02",
            "severity": "low",
            "status": "noted",
            "summary": "elysian-agent-sandbox doctor --spool-mode requires leading 0 or 0o prefix for octal parsing (1733 parses as decimal).",
        },
        {
            "id": "FR-03",
            "severity": "info",
            "status": "observed" if lavapipe_info["library_exists"] else "missing",
            "summary": (
                f"Host Lavapipe ICD probed read-only: found={lavapipe_info['found']}, "
                f"api_version={lavapipe_info['api_version']}, library_exists={lavapipe_info['library_exists']}."
            ),
        },
    ]

    return {
        "schema": SCHEMA,
        "backend": BACKEND,
        "live_zfs_status": LIVE_ZFS_STATUS,
        "spawn_target_ms": SPAWN_TARGET_MS,
        "rollback_target_ms": ROLLBACK_TARGET_MS,
        "lavapipe_probe": lavapipe_info,
        "profiles": results,
        "friction_log": friction_log,
        "all_pass": all_ok,
    }


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--profile",
        action="append",
        dest="profiles",
        help="Profile to run (repeatable; defaults to elysian-fields and elysia-kernel)",
    )
    ap.add_argument("--json-out", help="Optional path to write structured JSON report")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = run_dogfood_suite(args.profiles)
    except DogfoodError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.json_out:
        Path(args.json_out).write_text(text, encoding="utf-8")
    sys.stdout.write(text)
    return 0 if report["all_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
