"""Unit tests for `elysian_cyrene_vm_e2e` (Refs #40)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import elysian_cyrene_vm_e2e as mod


class CyreneVmE2eTests(unittest.TestCase):
    def test_plan_has_six_stages_and_strict_accounting(self) -> None:
        rep = mod._plan_report()
        self.assertEqual(rep["schema"], mod.SCHEMA)
        self.assertEqual(rep["mode"], "plan")
        self.assertEqual(rep["overall"], "planned")
        self.assertTrue(rep["accounting_ok"])
        self.assertEqual(rep["summary"]["planned"], 6)
        self.assertFalse(rep["inventory"]["use_sprout_default"])
        self.assertFalse(rep["inventory"]["allow_zvol_swap"])
        ok, errs = mod.validate_report(rep)
        self.assertTrue(ok, errs)

    def test_render_install_and_reboot_iso_eject_invariant(self) -> None:
        p1 = mod.build_install_qemu_argv(
            qemu_bin="/usr/bin/qemu-system-x86_64",
            ovmf_code="/run/ovmf/OVMF_CODE.fd",
            ovmf_vars_copy="/tmp/elysian-test/OVMF_VARS.fd",
            tpm_sock="/tmp/elysian-test/swtpm.sock",
            nvme_a="/tmp/elysian-test/a.qcow2",
            nvme_b="/tmp/elysian-test/b.qcow2",
            iso_path="/tmp/elysian-test/live.iso",
        )
        p2 = mod.build_reboot_qemu_argv(
            qemu_bin="/usr/bin/qemu-system-x86_64",
            ovmf_code="/run/ovmf/OVMF_CODE.fd",
            ovmf_vars_copy="/tmp/elysian-test/OVMF_VARS.fd",
            tpm_sock="/tmp/elysian-test/swtpm.sock",
            nvme_a="/tmp/elysian-test/a.qcow2",
            nvme_b="/tmp/elysian-test/b.qcow2",
        )
        joined_p1 = " ".join(p1)
        joined_p2 = " ".join(p2)
        self.assertIn("q35,smm=on", joined_p1)
        self.assertIn("tpm-tis", joined_p1)
        self.assertIn(mod.NVME_SERIAL_A, joined_p1)
        self.assertIn(mod.NVME_SERIAL_B, joined_p1)
        self.assertIn("ide-cd", joined_p1)
        self.assertIn("live.iso", joined_p1)
        self.assertNotIn("ide-cd", joined_p2)
        self.assertNotIn("media=cdrom", joined_p2)
        self.assertNotIn(".iso", joined_p2)
        with self.assertRaises(ValueError):
            mod.verify_iso_ejected(p1)

    def test_refuses_host_block_devices_sbctl_and_secrets(self) -> None:
        for bad in ("/dev/nvme0n1", "/dev/sda", "/var/lib/sbctl/keys", "/tmp/../etc/passwd"):
            with self.assertRaises(ValueError):
                mod._assert_safe_sandbox_path(bad, label="nvme_a")
        with self.assertRaises(ValueError):
            mod.build_reboot_qemu_argv(
                qemu_bin="qemu",
                ovmf_code="/run/ovmf/OVMF_CODE.fd",
                ovmf_vars_copy="/tmp/elysian-test/v.fd",
                tpm_sock="/tmp/elysian-test/t.sock",
                nvme_a="/tmp/elysian-test/same.qcow2",
                nvme_b="/tmp/elysian-test/same.qcow2",
            )
        rc = mod.main(["run", "--password=nope"])
        self.assertEqual(rc, mod.EXIT_FAIL)

    def test_parse_guest_json_and_validate_rejects_forged_pass(self) -> None:
        sample = (
            "booting...\n"
            f'{mod.JSON_PREFIX}{{"stage":"liveusb_iso_boot","status":"pass"}}\n'
            f"{mod.JSON_PREFIX}not-json\n"
            f'{mod.JSON_PREFIX}{{"stage":"zfs_mirror_provision","status":"pass"}}\n'
        )
        parsed = mod.parse_guest_json_lines(sample)
        self.assertEqual(set(parsed.keys()), {"liveusb_iso_boot", "zfs_mirror_provision"})

        forged = mod._plan_report()
        forged["overall"] = "pass"
        ok, errs = mod.validate_report(forged)
        self.assertFalse(ok)
        self.assertTrue(any("overall=='pass'" in e for e in errs))

    def test_run_without_iso_reports_honest_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rep_path = Path(td) / "rep.json"
            import io
            from contextlib import redirect_stdout

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = mod.main(["run"])
            self.assertEqual(rc, mod.EXIT_INCOMPLETE)
            rep = json.loads(buf.getvalue())
            self.assertEqual(rep["overall"], "incomplete")
            self.assertTrue(rep["accounting_ok"])
            self.assertGreaterEqual(rep["summary"]["skipped"], 4)
            self.assertEqual(rep["summary"]["pass"] + rep["summary"]["skipped"], 6)
            rep_path.write_text(buf.getvalue())
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                vrc = mod.main(["validate", str(rep_path)])
            self.assertEqual(vrc, mod.EXIT_PASS)


if __name__ == "__main__":
    unittest.main()
