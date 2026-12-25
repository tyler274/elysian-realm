"""Unit tests for the multi-lock scratch NVMe / USB torture & RO probe kit.

Runs 100% offline with zero disk writes and synthetic serials only.
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import elysian_scratch_hw_torture as kit  # noqa: E402


def _guard(
    device_by_id: str,
    *,
    expect_serial: str = "SYNTH-SCRATCH-1",
    confirm_wipe_serial: str = "SYNTH-SCRATCH-1",
    protected_serials: tuple[str, ...] = ("SYNTH-PROTECT-1",),
    require_usb: bool = False,
    resolved_map: dict[str, str] | None = None,
    mounts: str = "",
    zpool: str = "",
    serial: str | None = "SYNTH-SCRATCH-1",
    tran: str | None = "nvme",
) -> dict:
    rmap = resolved_map or {device_by_id: "/dev/nvme9n1"}
    return kit.validate_target_device(
        device_by_id,
        expect_serial=expect_serial,
        confirm_wipe_serial=confirm_wipe_serial,
        protected_serials=protected_serials,
        require_usb=require_usb,
        realpath_fn=lambda p: rmap.get(p, p),
        mount_reader=lambda: mounts,
        zpool_reader=lambda: zpool,
        serial_reader=lambda _p: serial,
        tran_reader=lambda _p: tran,
    )


class TestScratchHwTorture(unittest.TestCase):
    def test_plan_and_self_test_zero_writes(self) -> None:
        plan = kit.cmd_plan()
        self.assertTrue(plan["dry_run"])
        self.assertEqual(plan["writes_performed"], 0)
        self.assertFalse(plan["hardcoded_serials"])

        st = kit.cmd_self_test()
        self.assertTrue(st["ok"])
        self.assertTrue(st["dry_run"])
        self.assertEqual(st["writes_performed"], 0)
        self.assertEqual(st["torture_stages"], 13)

    def test_symlink_bypass_to_forbidden_host_path_refused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            link = pathlib.Path(td) / "evil-link"
            target = pathlib.Path(td) / "real-sbctl"
            target.mkdir()
            link.symlink_to("/var/lib/sbctl")
            res = kit.validate_target_device(
                str(link),
                expect_serial="SYNTH-1",
                confirm_wipe_serial="SYNTH-1",
                mount_reader=lambda: "",
                zpool_reader=lambda: "",
                serial_reader=lambda _p: "SYNTH-1",
                tran_reader=lambda _p: "nvme",
            )
            self.assertFalse(res["ok"])
            self.assertIn("symlink-resolves-to-forbidden-host-path", res["reasons"])

    def test_mounted_device_and_partition_refused(self) -> None:
        dev = "/dev/disk/by-id/nvme-SYNTH-SCRATCH"
        res_whole = _guard(dev, mounts="/dev/nvme9n1 /mnt ext4 rw 0 0\n")
        self.assertFalse(res_whole["ok"])
        self.assertTrue(any(r.startswith("device-mounted:") for r in res_whole["reasons"]))

        res_part = _guard(dev, mounts="/dev/nvme9n1p1 /boot vfat rw 0 0\n")
        self.assertFalse(res_part["ok"])
        self.assertTrue(any(r.startswith("device-mounted:") for r in res_part["reasons"]))

    def test_active_zpool_member_refused(self) -> None:
        dev = "/dev/disk/by-id/nvme-SYNTH-SCRATCH"
        zpool_out = "  pool: rpool\n  config:\n    mirror-0 ONLINE\n      /dev/nvme9n1p2 ONLINE\n"
        res = _guard(dev, zpool=zpool_out)
        self.assertFalse(res["ok"])
        self.assertTrue(any(r.startswith("active-zpool-member:") for r in res["reasons"]))

    def test_protected_serial_refused(self) -> None:
        dev = "/dev/disk/by-id/nvme-SYNTH-PROD"
        res = _guard(
            dev,
            expect_serial="SYNTH-PROTECT-1",
            confirm_wipe_serial="SYNTH-PROTECT-1",
            protected_serials=("synth-protect-1",),
            serial="SYNTH-PROTECT-1",
        )
        self.assertFalse(res["ok"])
        self.assertIn("protected-serial-refused", res["reasons"])

    def test_serial_mismatch_and_unreadable_refused(self) -> None:
        dev = "/dev/disk/by-id/nvme-SYNTH-SCRATCH"
        res_actual = _guard(dev, serial="OTHER-SERIAL")
        self.assertFalse(res_actual["ok"])
        self.assertIn("actual-serial-mismatch", res_actual["reasons"])

        res_confirm = _guard(dev, confirm_wipe_serial="WRONG-CONFIRM")
        self.assertFalse(res_confirm["ok"])
        self.assertIn("expect-and-confirm-serial-mismatch", res_confirm["reasons"])

        res_unreadable = _guard(dev, serial=None)
        self.assertFalse(res_unreadable["ok"])
        self.assertIn("serial-unreadable", res_unreadable["reasons"])

    def test_liveusb_refuses_non_usb_transport(self) -> None:
        dev = "/dev/disk/by-id/nvme-SYNTH-SCRATCH"
        res_nvme = _guard(dev, require_usb=True, tran="nvme")
        self.assertFalse(res_nvme["ok"])
        self.assertTrue(any(r.startswith("non-usb-transport:") for r in res_nvme["reasons"]))

        res_usb = _guard(dev, require_usb=True, tran="usb", resolved_map={dev: "/dev/sdb"})
        self.assertTrue(res_usb["ok"])

    def test_probe_agents_ro_argv_and_write_delta_fail_closed(self) -> None:
        argv = kit.build_probe_agents_ro_argv("/dev/nvme8n1")
        ok, errs = kit.validate_ro_qemu_argv(argv)
        self.assertTrue(ok, errs)

        bad_ro = [a.replace("readonly=on", "readonly=off") for a in argv]
        ok_bad, errs_bad = kit.validate_ro_qemu_argv(bad_ro)
        self.assertFalse(ok_bad)
        self.assertIn("forbidden-readonly-off", errs_bad)

        bad_snap = [a.replace("snapshot=on", "snapshot=off") for a in argv]
        ok_snap, errs_snap = kit.validate_ro_qemu_argv(bad_snap)
        self.assertFalse(ok_snap)
        self.assertIn("forbidden-snapshot-off", errs_snap)

        self.assertEqual(kit.verify_ro_write_delta(100, 100), (True, "ok", 0))
        self.assertEqual(kit.verify_ro_write_delta(100, 101)[0], False)
        self.assertEqual(kit.verify_ro_write_delta(100, 99)[0], False)
        self.assertEqual(kit.verify_ro_write_delta(None, 100), (False, "stat-unavailable", None))
        self.assertEqual(kit.verify_ro_write_delta(-1, -1), (False, "stat-negative", None))

    def test_read_block_stat_sectors_written_parses_field_6(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            d = root / "nvme9n1"
            d.mkdir()
            # 11 standard /sys/block/<dev>/stat fields; index 6 is sectors_written (512).
            (d / "stat").write_text("1 2 3 4 5 6 512 8 9 10 11\n", encoding="utf-8")
            self.assertEqual(kit.read_block_stat_sectors_written("/dev/nvme9n1", sys_block_root=root), 512)
            # Partition fallback to base device.
            self.assertEqual(kit.read_block_stat_sectors_written("/dev/nvme9n1p1", sys_block_root=root), 512)
            # Malformed file fails closed to None.
            (d / "stat").write_text("bad\n", encoding="utf-8")
            self.assertIsNone(kit.read_block_stat_sectors_written("/dev/nvme9n1", sys_block_root=root))

    def test_probes_failing_closed_on_error(self) -> None:
        def boom() -> str:
            raise RuntimeError("tool failed")

        res = kit.validate_target_device(
            "/dev/disk/by-id/nvme-SYNTH-SCRATCH",
            expect_serial="SYNTH-1",
            confirm_wipe_serial="SYNTH-1",
            realpath_fn=lambda _p: "/dev/nvme9n1",
            mount_reader=boom,
            zpool_reader=boom,
            serial_reader=lambda _p: "SYNTH-1",
            tran_reader=lambda _p: "nvme",
        )
        self.assertFalse(res["ok"])
        self.assertIn("mount-probe-failed:RuntimeError", res["reasons"])
        self.assertIn("zpool-probe-failed:RuntimeError", res["reasons"])

    def test_torture_plan_covers_rpool_19_and_agents_18(self) -> None:
        steps = kit.build_torture_plan("/dev/nvme9n1")
        names = [s["stage"] for s in steps]
        self.assertIn("rpool-19-create-mirror", names)
        self.assertIn("rpool-19-scrub", names)
        self.assertIn("rpool-19-zdb", names)
        self.assertIn("rpool-19-powerloss-export", names)
        self.assertIn("rpool-19-powerloss-import", names)
        self.assertIn("rpool-19-destroy", names)
        self.assertIn("agents-18-create-single", names)
        self.assertIn("agents-18-scrub", names)
        self.assertIn("agents-18-zdb", names)
        self.assertIn("agents-18-destroy", names)
        self.assertEqual(len(kit.RPOOL_19_FEATURES), 19)
        self.assertEqual(len(kit.AGENTS_18_FEATURES), 18)
        self.assertIn("zstd_compress", kit.AGENTS_18_FEATURES)
        self.assertIn("block_cloning_endian", kit.AGENTS_18_FEATURES)
        self.assertNotIn("large_dnode", kit.AGENTS_18_FEATURES)
        self.assertEqual(kit.RPOOL_19_FEATURES, kit.AGENTS_18_FEATURES + ("large_dnode",))
        rpool_step = next(s for s in steps if s["stage"] == "rpool-19-create-mirror")
        agents_step = next(s for s in steps if s["stage"] == "agents-18-create-single")
        self.assertIn("-d", rpool_step["argv"])
        self.assertEqual(sum(1 for tok in rpool_step["argv"] if tok.startswith("feature@")), 19)
        self.assertIn("-d", agents_step["argv"])
        self.assertEqual(sum(1 for tok in agents_step["argv"] if tok.startswith("feature@")), 18)

    def test_missing_zpool_binary_fails_closed(self) -> None:
        with mock.patch.object(kit.shutil, "which", return_value=None):
            with self.assertRaisesRegex(RuntimeError, "zpool-binary-missing"):
                kit._default_zpool_reader()
            res = kit.validate_target_device(
                "/dev/disk/by-id/nvme-SYNTH-SCRATCH",
                expect_serial="SYNTH-1",
                confirm_wipe_serial="SYNTH-1",
                realpath_fn=lambda _p: "/dev/nvme9n1",
                mount_reader=lambda: "",
                serial_reader=lambda _p: "SYNTH-1",
                tran_reader=lambda _p: "nvme",
            )
            self.assertFalse(res["ok"])
            self.assertIn("zpool-probe-failed:RuntimeError", res["reasons"])

    def test_manifest_and_out_symlink_bypass_refused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            manifest_link = base / "manifest.json"
            manifest_link.symlink_to("/var/lib/sbctl/keys/db/db.key")
            with self.assertRaisesRegex(ValueError, "manifest-path-forbidden"):
                kit._load_manifest(str(manifest_link))

            out_link = base / "report.json"
            out_link.symlink_to("/boot/evil.json")
            with self.assertRaisesRegex(ValueError, "out-path-forbidden"):
                kit._emit({"ok": True}, str(out_link))

    def test_dry_run_and_execute_mutually_exclusive(self) -> None:
        with self.assertRaises(SystemExit) as ctx:
            kit.main(["torture-scratch", "--dry-run", "--execute"])
        self.assertEqual(ctx.exception.code, 2)

    def test_probe_usb_gen2_uas_ok_and_never_recommends_pcie_p2p(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            usb_dev = root / "usb1"
            iface = usb_dev / "1-1:1.0"
            iface.mkdir(parents=True)
            (usb_dev / "speed").write_text("10000\n", encoding="utf-8")
            (iface / "driver").symlink_to("/sys/bus/usb/drivers/uas")
            res = kit.probe_usb_link_and_uas(iface, stop_root=root)
            self.assertTrue(res["ok"])
            self.assertEqual(res["speed_mbps"], 10000)
            self.assertTrue(res["usb3_ok"])
            self.assertTrue(res["gen2_10gbps"])
            self.assertEqual(res["driver"], "uas")
            self.assertTrue(res["driver_is_uas"])
            self.assertEqual(res["recommended_transport"], "usb-uasp-staged")
            self.assertEqual(res["writes_performed"], 0)
            self.assertTrue(res["read_only"])

    def test_probe_usb_gen1_uas_and_rejects_usb2_or_usb_storage(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            gen1 = root / "gen1"
            gen1.mkdir()
            (gen1 / "speed").write_text("5000\n", encoding="utf-8")
            (gen1 / "driver_name").write_text("uas\n", encoding="utf-8")
            r1 = kit.probe_usb_link_and_uas(gen1, stop_root=root)
            self.assertTrue(r1["ok"])
            self.assertTrue(r1["usb3_ok"])
            self.assertFalse(r1["gen2_10gbps"])
            self.assertEqual(r1["recommended_transport"], "usb-uasp-staged")

            usb2 = root / "usb2"
            usb2.mkdir()
            (usb2 / "speed").write_text("480\n", encoding="utf-8")
            (usb2 / "driver_name").write_text("usb-storage\n", encoding="utf-8")
            r2 = kit.probe_usb_link_and_uas(usb2, stop_root=root)
            self.assertFalse(r2["ok"])
            self.assertFalse(r2["usb3_ok"])
            self.assertFalse(r2["driver_is_uas"])
            self.assertEqual(r2["recommended_transport"], "cpu-staged")
            self.assertIn("usb-speed-below-5000:480", r2["reasons"])
            self.assertIn("driver-not-uas:usb-storage", r2["reasons"])

    def test_probe_usb_refuses_forbidden_path_and_cli_schema(self) -> None:
        bad = kit.probe_usb_link_and_uas(pathlib.Path("/var/lib/sbctl/keys"))
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["recommended_transport"], "denied")

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            dev = root / "usb"
            dev.mkdir()
            (dev / "speed").write_text("10000\n", encoding="utf-8")
            (dev / "driver_name").write_text("uas\n", encoding="utf-8")
            out_file = root / "bench.json"
            rc = kit.main([
                "probe-usb-llm-bench",
                "--sysfs-path",
                str(dev),
                "--payload-bytes",
                str(4096 * 16),
                "--out",
                str(out_file),
            ])
            self.assertEqual(rc, 0)
            data = kit.json.loads(out_file.read_text(encoding="utf-8"))
            self.assertTrue(data["ok"])
            self.assertTrue(data["read_only"])
            self.assertEqual(data["writes_performed"], 0)
            self.assertEqual(data["bench_plan"]["schema"], kit.LLM_BENCH_SCHEMA)
            self.assertEqual(data["bench_plan"]["transport"], "usb-uasp-staged")


if __name__ == "__main__":
    unittest.main()
