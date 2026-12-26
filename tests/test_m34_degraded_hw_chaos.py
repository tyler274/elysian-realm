"""Offline unit tests for scripts/run-dual-elysia-chaos.py and tests/m34-degraded-hw-chaos.json."""

from __future__ import annotations

import importlib.util
import json
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT_PATH = ROOT / "scripts" / "run-dual-elysia-chaos.py"
SPEC = importlib.util.spec_from_file_location("run_dual_elysia_chaos", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
chaos = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(chaos)


class TestM34DegradedHwChaos(unittest.TestCase):
    def test_report_schema_and_all_six_scenarios_pass(self) -> None:
        report = json.loads((ROOT / "tests" / "m34-degraded-hw-chaos.json").read_text(encoding="utf-8"))
        self.assertEqual(report["schema"], "elysian-m34-degraded-hw-chaos/v1")
        self.assertEqual(report["ticket"], "DAB-1634")
        self.assertFalse(report["l1_reboot_or_reset_invoked"])
        self.assertFalse(report["host_rpool_or_boot_touched"])
        self.assertEqual(report["totals"]["scenario_count"], 6)
        self.assertEqual(report["totals"]["scenarios_passed"], 6)
        self.assertEqual(report["totals"]["scenarios_failed"], 0)
        self.assertEqual(report["denylist_guards"]["status"], "pass")
        self.assertEqual(report["live_qmp_dual_elysia"]["status"], "env-blocked")
        self.assertIn("[env-blocked]", report["live_qmp_dual_elysia"]["reason"])

        live = chaos.run_all_scenarios(virtual_disk="virtual/l2-scratch.qcow2", skip_live_probe=True)
        self.assertEqual(live["scenarios"], report["scenarios"])
        self.assertEqual(live["totals"], report["totals"])
        self.assertEqual(live["denylist_guards"], report["denylist_guards"])

    def test_m28_6_denylist_and_path_rejections(self) -> None:
        for pci in ("144d:a80a", "144D:A80C"):
            with self.assertRaises(chaos.ChaosGuardError):
                chaos.assert_pci_allowed(pci)

        for bad_path in (
            "/dev/nvme0n1",
            "/dev/sda",
            "/./dev/null",
            "//boot/x",
            "/boot/efi/EFI",
            "/agents/elysian/rpool/test.img",
            "../escape.qcow2",
            "-rf",
            "bad\x00name.qcow2",
            "",
        ):
            with self.assertRaises(chaos.ChaosGuardError):
                chaos.validate_safe_path(bad_path, allow_missing=True)

        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / "real.json"
            target.write_text("{}", encoding="utf-8")
            link = pathlib.Path(td) / "link.json"
            link.symlink_to(target)
            with self.assertRaises(chaos.ChaosGuardError):
                chaos.validate_safe_path(str(link), allow_missing=True)
            sym_boot = pathlib.Path(td) / "sym_to_boot"
            sym_boot.symlink_to("/boot")
            with self.assertRaises(chaos.ChaosGuardError):
                chaos.validate_safe_path(str(sym_boot / "out.json"), allow_missing=True)

    def test_blkdebug_spec_and_cli_reject_denylisted_disk(self) -> None:
        spec = chaos.build_blkdebug_torn_write_spec("virtual/l2-scratch.qcow2")
        self.assertEqual(spec["driver"], "blkdebug")
        self.assertEqual(spec["inject-error"][0]["event"], "write_aio")

        rc = chaos.main(["--virtual-disk", "/dev/nvme0n1", "--skip-live-probe"])
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
