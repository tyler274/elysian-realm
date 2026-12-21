#!/usr/bin/env python3
"""Unit tests for `guest_hw_probe.py` (pass, degraded ZFS rc=0, skip, validation)."""

from __future__ import annotations

import unittest

from guest_hw_probe import run_guest_probe, validate_probe_report


def _healthy_fakes():
    files = {
        "/proc/mounts": "\n".join(
            [
                "rpool/nixos/root / zfs rw,relatime,xattr,posixacl 0 0",
                "rpool/nixos/nix /nix zfs rw,relatime,xattr,posixacl 0 0",
                "rpool/nixos/nix /nix/store zfs ro,nosuid,nodev,relatime,xattr,posixacl 0 0",
                "rpool/nixos/var /var zfs rw,relatime,xattr,posixacl 0 0",
                "rpool/nixos/home /home zfs rw,relatime,xattr,posixacl 0 0",
            ]
        ),
        "/sys/class/drm/card0/device/uevent": "DRIVER=virtio_gpu\nPCI_CLASS=30000\n",
        "/sys/class/input/event0/device/name": "QEMU USB Keyboard\n",
        "/proc/asound/cards": " 0 [Intel          ]: HDA-Intel - HDA Intel\n",
        "/sys/class/net/lo/operstate": "unknown\n",
        "/proc/sys/user/max_user_namespaces": "65536\n",
        "/proc/sys/kernel/unprivileged_userns_clone": "1\n",
    }
    dirs = {
        "/sys/class/nvme": ["nvme0", "nvme1"],
        "/sys/bus/pci/devices": ["0000:00:00.0", "0000:01:00.0", "0000:02:00.0"],
        "/dev/dri": ["card0", "renderD128"],
        "/sys/bus/pci/drivers/xhci_hcd": ["0000:00:04.0", "bind", "unbind"],
        "/dev/input": ["event0", "mice"],
        "/dev": ["null", "tpm0", "tpmrm0"],
        "/sys/kernel/iommu_groups": ["0", "1", "2"],
        "/sys/class/net": ["ens3", "lo"],
    }

    def run_cmd(argv: list[str], _timeout: float) -> tuple[int, str, str]:
        if argv[:2] == ["zpool", "status"]:
            return (
                0,
                "  pool: rpool\n state: ONLINE\nconfig:\n\t  mirror-0  ONLINE\nerrors: No known data errors\n",
                "",
            )
        if argv[:2] == ["zpool", "scrub"]:
            return 0, "", ""
        if argv[0] == "lspci":
            return 0, "00:00.0 Host bridge\n01:00.0 Non-Volatile memory controller\n", ""
        if argv[0] == "tpm2_pcrread":
            return 0, "  sha256:\n    0 : 0xABCD\n    7 : 0x1234\n", ""
        if argv[:2] == ["ip", "-br"]:
            return 0, "lo UNKNOWN 127.0.0.1/8\nens3 UP 10.0.2.15/24\n", ""
        return 127, "", "missing"

    return (
        run_cmd,
        lambda p: files.get(p),
        lambda d: list(dirs.get(d, [])),
        lambda: (True, "tcp 127.0.0.1:12345 echo ok"),
    )


class GuestHwProbeTests(unittest.TestCase):
    def test_all_probes_pass_and_report_validates(self) -> None:
        run_cmd, read_file, list_dir, lb = _healthy_fakes()
        report = run_guest_probe(
            run_cmd=run_cmd,
            read_file=read_file,
            list_dir=list_dir,
            loopback_check=lb,
        )
        self.assertEqual(validate_probe_report(report), [])
        self.assertEqual(report["overall"], {"verdict": "pass", "exit_code": 0})
        self.assertEqual(report["counts"], {"pass": 9, "fail": 0, "skip": 0, "total": 9})
        self.assertTrue(report["read_only"])
        self.assertEqual(report["probes"][2]["data"]["iommu_group_count"], 3)
        self.assertTrue(report["probes"][7]["data"]["ip_addr_available"])

    def test_degraded_zpool_with_rc0_fails_closed(self) -> None:
        base_cmd, read_file, list_dir, lb = _healthy_fakes()

        def degraded_cmd(argv: list[str], timeout: float) -> tuple[int, str, str]:
            if argv[:2] == ["zpool", "status"]:
                return (
                    0,
                    "  pool: rpool\n state: DEGRADED\nconfig:\n\t  mirror-0  DEGRADED\nerrors: 1 data errors\n",
                    "",
                )
            return base_cmd(argv, timeout)

        report = run_guest_probe(
            run_cmd=degraded_cmd,
            read_file=read_file,
            list_dir=list_dir,
            loopback_check=lb,
        )
        self.assertEqual(validate_probe_report(report), [])
        self.assertEqual(report["overall"], {"verdict": "fail", "exit_code": 1})
        self.assertEqual(report["probes"][0]["status"], "fail")

    def test_missing_optional_binaries_report_incomplete_not_pass(self) -> None:
        base_cmd, read_file, list_dir, lb = _healthy_fakes()

        def no_tpm_tool(argv: list[str], timeout: float) -> tuple[int, str, str]:
            if argv[0] == "tpm2_pcrread":
                return 127, "", "not found"
            return base_cmd(argv, timeout)

        report = run_guest_probe(
            run_cmd=no_tpm_tool,
            read_file=read_file,
            list_dir=list_dir,
            loopback_check=lb,
        )
        self.assertEqual(validate_probe_report(report), [])
        self.assertEqual(report["overall"], {"verdict": "incomplete", "exit_code": 2})
        self.assertEqual(report["counts"]["skip"], 1)

    def test_missing_dataset_and_validator_rejects_bool_counts(self) -> None:
        run_cmd, base_read, list_dir, lb = _healthy_fakes()

        def missing_home(path: str) -> str | None:
            if path == "/proc/mounts":
                return "rpool/nixos/root / zfs rw 0 0\nrpool/nixos/nix /nix zfs rw 0 0\n"
            return base_read(path)

        report = run_guest_probe(
            run_cmd=run_cmd,
            read_file=missing_home,
            list_dir=list_dir,
            loopback_check=lb,
        )
        self.assertEqual(validate_probe_report(report), [])
        self.assertEqual(report["probes"][1]["status"], "fail")
        self.assertEqual(report["overall"]["exit_code"], 1)

        tampered = dict(report)
        tampered["counts"] = dict(report["counts"], fail=True)
        self.assertTrue(validate_probe_report(tampered))

    def test_allow_scrub_invokes_zpool_scrub_and_sets_read_only_false(self) -> None:
        base_cmd, read_file, list_dir, lb = _healthy_fakes()
        calls: list[list[str]] = []

        def tracking_cmd(argv: list[str], timeout: float) -> tuple[int, str, str]:
            calls.append(argv)
            return base_cmd(argv, timeout)

        report = run_guest_probe(
            allow_scrub=True,
            run_cmd=tracking_cmd,
            read_file=read_file,
            list_dir=list_dir,
            loopback_check=lb,
        )
        self.assertEqual(validate_probe_report(report), [])
        self.assertFalse(report["read_only"])
        self.assertIn(["zpool", "scrub", "-w", "rpool"], calls)


if __name__ == "__main__":
    unittest.main()
