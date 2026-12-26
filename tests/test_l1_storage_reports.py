"""Schema and hygiene validation tests for Wave 89B L1 storage reports (DAB-1576)."""

import json
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BLKDEBUG_REPORT = REPO_ROOT / "tests" / "l1-blkdebug-powercut-report.json"
NFS_RDMA_REPORT = REPO_ROOT / "tests" / "nfs-rdma-conformance.json"
XFSTESTS_BASELINE = REPO_ROOT / "tests" / "xfstests-baseline.json"

FORBIDDEN_PATTERNS = (
    r"PRIVATE KEY",
    r"ssh-ed25519\s+AAAA",
    r"/dev/disk/by-id/",
    r"/home/",
    r"\u2014",
    r"\u2013",
)


class L1StorageReportsTests(unittest.TestCase):
    def _assert_hygiene(self, path: Path) -> str:
        text = path.read_text(encoding="utf-8")
        for pat in FORBIDDEN_PATTERNS:
            self.assertIsNone(re.search(pat, text), f"{path.name} matched forbidden pattern {pat!r}")
        return text

    def test_blkdebug_powercut_report_schema_and_values(self) -> None:
        data = json.loads(self._assert_hygiene(BLKDEBUG_REPORT))
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(data["ticket"], "DAB-1576")
        self.assertTrue(data["environment"]["cleanup_verified"])
        self.assertTrue(data["environment"]["kvm_nested_available"])
        self.assertFalse(data["environment"]["sudo_nopasswd"])

        by_id = {p["id"]: p for p in data["probes"]}
        qmp = by_id["qmp_blkdebug_nvme_pcie_root_port"]
        self.assertEqual(qmp["status"], "passed")
        self.assertEqual(qmp["blkdebug_node_drv"], "blkdebug")
        self.assertTrue(qmp["device_del_ok"])
        self.assertTrue(qmp["system_reset_ok"])
        self.assertEqual(qmp["exit_code"], 0)
        self.assertEqual(by_id["elysian_fault_lab_suite"]["status"], "passed")
        self.assertEqual(by_id["elysian_l1_zfs_provision_suite"]["status"], "passed")
        self.assertEqual(by_id["l1_virtual_nvme_zpool_create_ashift12"]["status"], "env_blocked")
        self.assertEqual(by_id["l1_ext4_sparse_mkfs_fsck"]["e2fsck_rc"], 0)

    def test_nfs_rdma_conformance_schema_and_env_blocks(self) -> None:
        data = json.loads(self._assert_hygiene(NFS_RDMA_REPORT))
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(data["wave89_ticket"], "DAB-1576")
        probe = data["l1_environment_probe"]
        self.assertTrue(probe["rdma_link_empty"])
        self.assertIn("ro", probe["cache_ro_mount_options"].split(","))

        by_id = {s["id"]: s for s in data["scenarios"]}
        self.assertEqual(by_id["revoke_before_reclaim_fence"]["status"], "passed_loom_dpor")
        self.assertTrue(by_id["softroce_rxe_live_knfsd_mount"]["status"].startswith("env_blocked"))
        self.assertTrue(by_id["softiwarp_siw_live_knfsd_mount"]["status"].startswith("env_blocked"))
        self.assertEqual(by_id["hardware_rnic_rocev2_nfsordma"]["status"], "hardware_blocked_dab_638")

    def test_xfstests_baseline_l1_probe_recorded(self) -> None:
        data = json.loads(self._assert_hygiene(XFSTESTS_BASELINE))
        self.assertEqual(data["schema"], "xfstests-baseline/v1")
        probe = data["l1_storage_probe"]
        self.assertEqual(probe["ticket"], "DAB-1576")
        self.assertEqual(probe["ext4_mkfs_rc"], 0)
        self.assertEqual(probe["ext4_e2fsck_rc"], 0)
        self.assertIn("zfs", probe["kernel_fs_support"])
        self.assertIn("ext4", probe["kernel_fs_support"])


if __name__ == "__main__":
    unittest.main()
