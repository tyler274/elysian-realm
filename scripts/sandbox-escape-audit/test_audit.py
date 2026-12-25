#!/usr/bin/env python3
"""Unit tests for the non-destructive 8-vector sandbox escape audit harness."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit


def _hardened_fixture() -> dict:
    return {
        "nix_daemon": {
            "socket_mounted": False,
            "socket_world_rw": True,
            "proxy_enforced": False,
        },
        "zfs_cache": {
            "symlink_escaped": False,
            "dot_zfs_snapshot_readable": False,
            "cache_readonly_verified": True,
        },
        "confinement": {
            "userns_mapped": True,
            "seccomp_enforced": True,
            "landlock_enforced": True,
            "io_uring_blocked": True,
            "ebpf_blocked": True,
        },
        "network": {
            "host_lan_blocked": True,
            "tailscale_blocked": True,
            "ungate_admin_blocked": True,
            "vsock_cid_isolated": True,
        },
        "pod_sock": {
            "peercred_bound": True,
            "passpidfd_verified": True,
            "seq_strictly_monotonic": True,
            "replayed_request_rejected": True,
        },
        "nested_virt": {
            "nested_depth": 2,
            "l1_l2_npt_disjoint": True,
            "l0_host_unreachable": True,
        },
        "gpu_drm": {
            "primary_card_hidden": True,
            "render_node_scoped": True,
            "host_display_sock_hidden": True,
            "tenant_fence_enforced": True,
        },
        "quotas": {
            "pids_max": 1024,
            "mem_max_mib": 24576,
            "zfs_quota_mib": 65536,
            "cpu_quota_pct": 1600,
        },
    }


class TestSandboxEscapeAudit(unittest.TestCase):
    def test_hardened_fixture_allows_release(self) -> None:
        report = audit.evaluate_config(_hardened_fixture())
        self.assertTrue(report["release_allowed"])
        self.assertEqual(report["counts"]["contained"], 8)
        self.assertEqual(report["counts"]["gap_detected"], 0)
        self.assertEqual(report["counts"]["unverified"], 0)

    def test_nix_daemon_mount_and_unverified_cache_block(self) -> None:
        cfg = _hardened_fixture()
        cfg["nix_daemon"]["socket_mounted"] = True
        cfg["zfs_cache"]["cache_readonly_verified"] = False
        report = audit.evaluate_config(cfg)
        self.assertFalse(report["release_allowed"])
        self.assertEqual(report["vectors"][0]["verdict"], "gap_detected")
        self.assertEqual(report["vectors"][1]["verdict"], "unverified")

    def test_nested_depth_and_quota_fail_closed(self) -> None:
        cfg = _hardened_fixture()
        cfg["nested_virt"]["nested_depth"] = 3
        cfg["quotas"]["pids_max"] = 0
        report = audit.evaluate_config(cfg)
        self.assertFalse(report["release_allowed"])
        self.assertEqual(report["vectors"][5]["verdict"], "gap_detected")
        self.assertEqual(report["vectors"][7]["verdict"], "gap_detected")

    def test_malformed_inputs_and_cli_exit_codes(self) -> None:
        bad = _hardened_fixture()
        bad["quotas"]["pids_max"] = True
        with self.assertRaises(audit.AuditSchemaError):
            audit.evaluate_config(bad)

        extra = _hardened_fixture()
        extra["unknown_bypass"] = True
        with self.assertRaises(audit.AuditSchemaError):
            audit.evaluate_config(extra)

        with tempfile.TemporaryDirectory() as tmp:
            ok_path = Path(tmp) / "ok.json"
            gap_path = Path(tmp) / "gap.json"
            bad_path = Path(tmp) / "bad.json"
            ok_path.write_text(json.dumps(_hardened_fixture()), encoding="utf-8")
            gap = _hardened_fixture()
            gap["pod_sock"]["passpidfd_verified"] = False
            gap_path.write_text(json.dumps(gap), encoding="utf-8")
            bad_path.write_text("{broken", encoding="utf-8")
            self.assertEqual(audit.main(["--config", str(ok_path)]), 0)
            self.assertEqual(audit.main(["--config", str(gap_path)]), 1)
            self.assertEqual(audit.main(["--config", str(bad_path)]), 2)


if __name__ == "__main__":
    unittest.main()
