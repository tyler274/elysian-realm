"""Unit and regression tests for Phase 2 sandbox escape audit (DAB-1195)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import audit_phase2 as p2


class TestEscapeAuditPhase2(unittest.TestCase):
    def test_self_probe_all_contained(self) -> None:
        report = p2.evaluate_phase2_config({"schema": p2.SCHEMA})
        self.assertTrue(report["release_allowed"])
        self.assertEqual(report["gaps"], [])
        self.assertTrue(all(report["probes"].values()))

    def test_unknown_schema_key_rejected(self) -> None:
        with self.assertRaises(p2.AuditSchemaError):
            p2.evaluate_phase2_config({"schema": p2.SCHEMA, "unknown_bypass": True})

    def test_wave67_regressions_blocked(self) -> None:
        self.assertFalse(p2.is_safe_audit_path_p2("/agents/elysian/.ZFS/snapshot/s1"))
        self.assertFalse(p2.is_safe_audit_path_p2("/etc/zfs/keys/agents-elysian.key"))
        self.assertFalse(p2.is_safe_audit_path_p2("/dev/sdd"))
        self.assertFalse(p2.is_safe_rel_cache_path_p2("agents/elysian/cache/.zfs/snapshot/s1"))
        self.assertFalse(p2.is_safe_rel_cache_path_p2("agents/elysian/cache/.ZFS/snapshot/s1"))
        self.assertFalse(p2.is_valid_repo_p2("../.."))
        self.assertFalse(p2.is_valid_repo_p2("./."))
        self.assertTrue(p2.is_valid_repo_p2("tyler274/elysian-realm"))
        self.assertFalse(p2.validate_api_route_p2("/api/v1/proxy?target=http://127.0.0.1:9000"))
        self.assertFalse(p2.validate_api_route_p2("/api/v1/proxy?target=http://169.254.169.254"))
        self.assertFalse(p2.validate_api_route_p2("/api/v1/proxy?target=http://100.64.0.1"))
        self.assertFalse(p2.validate_worker_branch_p2("tp/worker-10-evil", "tp/worker-1"))
        self.assertFalse(p2.validate_worker_branch_p2("tp/worker-1/foo?bar", "tp/worker-1/"))
        self.assertFalse(p2.validate_worker_branch_p2("MAIN", "tp/"))
        self.assertTrue(p2.validate_worker_branch_p2("tp/worker-1/fix", "tp/worker-1/"))
        self.assertFalse(p2.validate_gpu_device_node("/dev/dri/card0"))
        self.assertTrue(p2.validate_gpu_device_node("/dev/dri/renderD128"))
        self.assertEqual(p2.parse_strict_octal_mode("1733"), 0o1733)
        self.assertFalse(p2.verify_vmcb02_bitmap_disjoint(0x10000, 0x11000, 0, 0))
        self.assertTrue(p2.verify_vmcb02_bitmap_disjoint(0x10000, 0x13000, 0, 0))

    def test_spaced_secret_marker_caught(self) -> None:
        key = "_".join(("bambu", "access", "code"))
        self.assertTrue(p2.contains_secret_marker_p2(f'{key} = "SYNTH123"'))
        self.assertFalse(p2.contains_secret_marker_p2("clean commit message"))

    def test_full_config_with_gap_fails_closed(self) -> None:
        report = p2.evaluate_phase2_config(
            {
                "schema": p2.SCHEMA,
                "audit_paths": ["/agents/elysian/.ZFS/snapshot/s1"],
                "spool_mode": "0777",
                "svm_bitmaps": {
                    "c12_iopm_pa": 0x10000,
                    "c02_iopm_pa": 0x11000,
                    "c12_msrpm_pa": 0,
                    "c02_msrpm_pa": 0,
                },
                "nested_quota": {"depth": 2, "quota_mib": 16, "total_pages": 4097},
            }
        )
        self.assertFalse(report["release_allowed"])
        self.assertEqual(len(report["gaps"]), 4)


if __name__ == "__main__":
    unittest.main()
