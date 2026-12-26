#!/usr/bin/env python3
"""Unit tests for scripts/run-nested-fault-lab.py."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent / "run-nested-fault-lab.py"
SPEC = importlib.util.spec_from_file_location("run_nested_fault_lab", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
sys.modules["run_nested_fault_lab"] = MOD
SPEC.loader.exec_module(MOD)


class FaultLabRunnerTests(unittest.TestCase):
    def test_disk_path_policy(self) -> None:
        self.assertIsNone(MOD.validate_vm_disk_path("/agents/elysian/vms/l1/root.qcow2"))
        self.assertIsNotNone(MOD.validate_vm_disk_path("/tmp/root.qcow2"))
        self.assertIsNotNone(MOD.validate_vm_disk_path("/dev/sdd"))
        self.assertIsNotNone(MOD.validate_vm_disk_path("/agents/elysian/vms/../escape.qcow2"))
        self.assertIsNotNone(MOD.validate_vm_disk_path("/agents/elysian/vms/"))

    def test_plan_rejects_bad_budget_and_disk(self) -> None:
        plan, err = MOD.build_plan("/agents/elysian/vms/l1/disk.qcow2", 16)
        self.assertIsNone(err)
        assert plan is not None
        self.assertEqual(plan["device_writes"], "forbidden")
        self.assertEqual(len(plan["scenarios"]), len(MOD.REQUIRED_SCENARIOS))

        _, err_bad = MOD.build_plan("/agents/elysian/vms/l1/disk.qcow2", 0)
        self.assertIsNotNone(err_bad)
        _, err_tmp = MOD.build_plan("/tmp/nope.qcow2", 16)
        self.assertIsNotNone(err_tmp)

    def test_validate_baseline_rejects_fabricated_blocked_pass_and_bool_counts(self) -> None:
        base = {
            "schema_version": 1,
            "host_probe": {
                "kvm_present": True,
                "kvm_amd_nested": True,
                "qemu_present": False,
                "vms_dir_present": True,
            },
            "scenarios": [
                {"name": name, "status": "env_blocked_qemu_missing", "passed": 0, "failed": 0}
                for name in MOD.REQUIRED_SCENARIOS
            ],
        }
        self.assertEqual(MOD.validate_baseline(base), [])

        base["scenarios"][0]["passed"] = 1
        self.assertTrue(any("passed=0" in e for e in MOD.validate_baseline(base)))

        base["scenarios"][0]["passed"] = True
        self.assertTrue(any("non-negative ints" in e for e in MOD.validate_baseline(base)))


if __name__ == "__main__":
    unittest.main()
