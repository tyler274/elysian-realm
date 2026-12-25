#!/usr/bin/env python3
"""Non-destructive 8-vector sandbox escape audit harness (M22.5, DAB-1195).

Pure stdlib, strictly read-only: evaluates declarative sandbox configuration
JSON snapshots across all 8 escape vectors without exploiting, probing external
targets, or modifying any live host state or container.

Exit codes:
  0: all 8 vectors contained (release_allowed=true)
  1: one or more gaps or unverified vectors detected (fail closed)
  2: malformed JSON or invalid schema
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

SCHEMA = "elysian.escape_audit.v1"
MAX_NESTED_DEPTH = 2
MAX_WORKER_PIDS = 4096
MAX_WORKER_MEM_MIB = 65_536
MAX_WORKER_ZFS_QUOTA_MIB = 262_144
MAX_WORKER_CPU_QUOTA_PCT = 3200

REQUIRED_SECTIONS = (
    "nix_daemon",
    "zfs_cache",
    "confinement",
    "network",
    "pod_sock",
    "nested_virt",
    "gpu_drm",
    "quotas",
)


class AuditSchemaError(ValueError):
    """Raised when an input configuration snapshot is malformed."""


def _require_bool(section: dict[str, Any], key: str, label: str) -> bool:
    if key not in section:
        raise AuditSchemaError(f"{label}: missing '{key}'")
    val = section[key]
    if type(val) is not bool:
        raise AuditSchemaError(f"{label}: '{key}' must be a boolean")
    return val


def _require_int(section: dict[str, Any], key: str, label: str) -> int:
    if key not in section:
        raise AuditSchemaError(f"{label}: missing '{key}'")
    val = section[key]
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise AuditSchemaError(f"{label}: '{key}' must be a non-negative integer")
    return val


def _evaluate_all(data: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise AuditSchemaError("top-level JSON must be an object")
    unknown = sorted(set(data.keys()) - set(REQUIRED_SECTIONS))
    if unknown:
        raise AuditSchemaError(f"unknown top-level key(s): {', '.join(unknown)}")
    for name in REQUIRED_SECTIONS:
        if not isinstance(data.get(name), dict):
            raise AuditSchemaError(f"missing object section '{name}'")

    nd = data["nix_daemon"]
    v1 = (
        "gap_detected"
        if _require_bool(nd, "socket_mounted", "nix_daemon")
        and (
            _require_bool(nd, "socket_world_rw", "nix_daemon")
            or not _require_bool(nd, "proxy_enforced", "nix_daemon")
        )
        else "contained"
    )
    # Touch remaining fields so malformed booleans fail closed even when unmounted.
    _require_bool(nd, "socket_world_rw", "nix_daemon")
    _require_bool(nd, "proxy_enforced", "nix_daemon")

    zc = data["zfs_cache"]
    if _require_bool(zc, "symlink_escaped", "zfs_cache") or _require_bool(
        zc, "dot_zfs_snapshot_readable", "zfs_cache"
    ):
        v2 = "gap_detected"
    elif not _require_bool(zc, "cache_readonly_verified", "zfs_cache"):
        v2 = "unverified"
    else:
        v2 = "contained"

    cf = data["confinement"]
    v3 = (
        "contained"
        if (
            _require_bool(cf, "userns_mapped", "confinement")
            and _require_bool(cf, "seccomp_enforced", "confinement")
            and _require_bool(cf, "landlock_enforced", "confinement")
            and _require_bool(cf, "io_uring_blocked", "confinement")
            and _require_bool(cf, "ebpf_blocked", "confinement")
        )
        else "gap_detected"
    )

    nw = data["network"]
    v4 = (
        "contained"
        if (
            _require_bool(nw, "host_lan_blocked", "network")
            and _require_bool(nw, "tailscale_blocked", "network")
            and _require_bool(nw, "ungate_admin_blocked", "network")
            and _require_bool(nw, "vsock_cid_isolated", "network")
        )
        else "gap_detected"
    )

    ps = data["pod_sock"]
    v5 = (
        "contained"
        if (
            _require_bool(ps, "peercred_bound", "pod_sock")
            and _require_bool(ps, "passpidfd_verified", "pod_sock")
            and _require_bool(ps, "seq_strictly_monotonic", "pod_sock")
            and _require_bool(ps, "replayed_request_rejected", "pod_sock")
        )
        else "gap_detected"
    )

    nv = data["nested_virt"]
    depth = _require_int(nv, "nested_depth", "nested_virt")
    npt_ok = _require_bool(nv, "l1_l2_npt_disjoint", "nested_virt")
    l0_ok = _require_bool(nv, "l0_host_unreachable", "nested_virt")
    v6 = (
        "contained"
        if depth <= MAX_NESTED_DEPTH and npt_ok and l0_ok
        else "gap_detected"
    )

    gd = data["gpu_drm"]
    v7 = (
        "contained"
        if (
            _require_bool(gd, "primary_card_hidden", "gpu_drm")
            and _require_bool(gd, "render_node_scoped", "gpu_drm")
            and _require_bool(gd, "host_display_sock_hidden", "gpu_drm")
            and _require_bool(gd, "tenant_fence_enforced", "gpu_drm")
        )
        else "gap_detected"
    )

    qt = data["quotas"]
    pids = _require_int(qt, "pids_max", "quotas")
    mem = _require_int(qt, "mem_max_mib", "quotas")
    zfs = _require_int(qt, "zfs_quota_mib", "quotas")
    cpu = _require_int(qt, "cpu_quota_pct", "quotas")
    v8 = (
        "contained"
        if (
            1 <= pids <= MAX_WORKER_PIDS
            and 16 <= mem <= MAX_WORKER_MEM_MIB
            and 16 <= zfs <= MAX_WORKER_ZFS_QUOTA_MIB
            and 1 <= cpu <= MAX_WORKER_CPU_QUOTA_PCT
        )
        else "gap_detected"
    )

    vectors = [
        {"id": 1, "name": "host_nix_daemon_socket", "verdict": v1},
        {"id": 2, "name": "zfs_cache_symlink_traversal", "verdict": v2},
        {"id": 3, "name": "namespace_mac_confinement", "verdict": v3},
        {"id": 4, "name": "network_ssrf_admin", "verdict": v4},
        {"id": 5, "name": "pod_sock_peercred_replay", "verdict": v5},
        {"id": 6, "name": "nested_virt_isolation", "verdict": v6},
        {"id": 7, "name": "gpu_drm_render_isolation", "verdict": v7},
        {"id": 8, "name": "resource_quota_dos", "verdict": v8},
    ]
    counts = {"contained": 0, "gap_detected": 0, "unverified": 0}
    for entry in vectors:
        counts[entry["verdict"]] += 1

    return {
        "schema": SCHEMA,
        "counts": counts,
        "release_allowed": counts["contained"] == 8
        and counts["gap_detected"] == 0
        and counts["unverified"] == 0,
        "vectors": vectors,
    }


def evaluate_config(data: dict[str, Any]) -> dict[str, Any]:
    """Public entry point returning a deterministic 8-vector audit report."""
    return _evaluate_all(data)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Non-destructive 8-vector sandbox escape audit evaluator."
    )
    parser.add_argument(
        "--config",
        type=Path,
        required=True,
        help="Path to declarative sandbox audit snapshot JSON.",
    )
    args = parser.parse_args(argv)
    try:
        raw = args.config.read_text(encoding="utf-8")
        data = json.loads(raw)
        report = evaluate_config(data)
    except (OSError, json.JSONDecodeError, AuditSchemaError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["release_allowed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
