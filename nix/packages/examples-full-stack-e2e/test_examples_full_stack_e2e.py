#!/usr/bin/env python3
"""Unit tests for `examples_full_stack_e2e` parsing and validation helpers (`DAB-774`)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import examples_full_stack_e2e as mod  # noqa: E402


class TestExamplesFullStackE2E(unittest.TestCase):
    def test_secure_boot_efivar(self) -> None:
        self.assertTrue(mod.parse_secure_boot_efivar(bytes([6, 0, 0, 0, 1])))
        self.assertFalse(mod.parse_secure_boot_efivar(bytes([6, 0, 0, 0, 0])))
        with self.assertRaises(ValueError):
            mod.parse_secure_boot_efivar(bytes([6, 0, 0]))

    def test_utf16le_efivar_and_loader_identity(self) -> None:
        raw = b"\x06\x00\x00\x00" + "PhiLia093 0.0.32\x00".encode("utf-16le")
        self.assertEqual(mod.parse_utf16le_efivar(raw), "PhiLia093 0.0.32")
        ok, _ = mod.check_loader_identity("PhiLia093 0.0.32")
        self.assertTrue(ok)
        ok_legacy, detail = mod.check_loader_identity("Sprout 0.0.31")
        self.assertFalse(ok_legacy)
        self.assertIn("legacy", detail)
        ok_bad, _ = mod.check_loader_identity("systemd-boot 257")
        self.assertFalse(ok_bad)

    def test_menu_text_checks(self) -> None:
        ok, issues = mod.check_menu_text("Elysian Realm (NixOS)\nElysia\n")
        self.assertTrue(ok, issues)
        ok_bad, issues_bad = mod.check_menu_text("Sprout Boot\nNixOS\nElysia\n")
        self.assertFalse(ok_bad)
        self.assertTrue(any("Sprout" in i for i in issues_bad))
        ok_miss, _ = mod.check_menu_text("NixOS only\n")
        self.assertFalse(ok_miss)

    def test_elyld_probe_and_elymalloc_maps(self) -> None:
        ok, detail = mod.parse_elyld_probe_output(
            "ELYLD_PROBE_OK pid=42 sys=Linux rel=6.12 arch=x86_64 elymalloc=yes mi_version=307 alloc_check=ok\n"
        )
        self.assertTrue(ok, detail)
        ok_no, _ = mod.parse_elyld_probe_output("ELYLD_PROBE_OK pid=1 elymalloc=no\n")
        self.assertFalse(ok_no)
        maps_ok, miss = mod.parse_elymalloc_maps(
            {
                "plasmashell": "7f000-7f100 r-xp /nix/store/abc-elymalloc/lib/libmimalloc.so",
                "kwin_wayland": "7f000-7f100 r-xp /nix/store/abc-elymalloc/lib/libmimalloc.so",
            },
            ("plasmashell", "kwin_wayland"),
        )
        self.assertTrue(maps_ok, miss)
        maps_bad, miss_bad = mod.parse_elymalloc_maps(
            {"plasmashell": "libc.so.6", "kwin_wayland": "libmimalloc.so"},
            ("plasmashell", "kwin_wayland"),
        )
        self.assertFalse(maps_bad)
        self.assertEqual(miss_bad, ["plasmashell"])

    def test_coredump_and_journal_parsers(self) -> None:
        self.assertTrue(mod.parse_coredumpctl("No coredumps found.\n")[0])
        ok, detail = mod.parse_coredumpctl(
            "TIME PID UID GID SIG COREFILE EXE SIZE\nMon 2026-12-23 1234 1000 100 SIGSEGV present /nix/store/x-kate/bin/kate 1.2M\n"
        )
        self.assertFalse(ok)
        self.assertIn("1 coredump", detail)
        self.assertTrue(mod.parse_journal_crashes("pipewire: missing device\nsddm: auth ok\n")[0])
        ok_j, hits = mod.parse_journal_crashes("kernel: kate[1234]: segfault at 0 ip 00007f\nplasmashell: ok\n")
        self.assertFalse(ok_j)
        self.assertEqual(len(hits), 1)

    def test_zfs_and_elysia_boot_parsers(self) -> None:
        ok, issues = mod.parse_zfs_health(
            "pool 'rpool' is healthy\n",
            "rpool/nixos/root@elysian-rebuild-gen-1-20261222\n",
        )
        self.assertTrue(ok, issues)
        ok_all, issues_all = mod.parse_zfs_health(
            "all pools are healthy\n",
            "rpool/nixos/root@elysian-rebuild-gen-1-20261222\n",
        )
        self.assertTrue(ok_all, issues_all)
        ok_bad, _ = mod.parse_zfs_health("pool 'rpool' is DEGRADED\n", "")
        self.assertFalse(ok_bad)

        el_ok, el_issues = mod.parse_elysia_boot_serial(
            "[elysia-uefi] Elysia x86_64 UEFI EFI-stub starting\nELYSIA_NIXOS_SMOKE_PASS\nELYSIA_EXIT=0\n"
        )
        self.assertTrue(el_ok, el_issues)
        el_missing_exit, _ = mod.parse_elysia_boot_serial(
            "[elysia-uefi] Elysia x86_64 UEFI EFI-stub starting\nELYSIA_NIXOS_SMOKE_PASS\n"
        )
        self.assertFalse(el_missing_exit)
        el_bad, _ = mod.parse_elysia_boot_serial("Linux version 6.12\n")
        self.assertFalse(el_bad)

    def test_parse_app_elymalloc_maps_ignores_pty_echo(self) -> None:
        raw = (
            "if [ -n \"$pid\" ]; then echo PID=$pid; grep -ciE 'mimalloc|elymalloc' /proc/$pid/maps; fi\r\n"
            "PID=1862\r\n"
            "10\r\n"
        )
        ok, detail = mod.parse_app_elymalloc_maps(raw, "konsole")
        self.assertTrue(ok)
        self.assertEqual(detail, "pid=1862 elymalloc_maps=10")
        ok2, detail2 = mod.parse_app_elymalloc_maps("echo PID=$pid;\r\nPID=none\r\n", "kate")
        self.assertFalse(ok2)
        self.assertEqual(detail2, "kate not running")
        ok3, detail3 = mod.parse_app_elymalloc_maps("\rPID=2051\r\n10\r\n", "kinfocenter")
        self.assertTrue(ok3)
        self.assertEqual(detail3, "pid=2051 elymalloc_maps=10")

    def test_record_timing_and_serial_milestones(self) -> None:
        timings: dict[str, float] = {}
        val = mod.record_timing(timings, "boot1_menu_s", 10.0, 12.3456)
        self.assertEqual(val, 2.346)
        self.assertEqual(timings["boot1_menu_s"], 2.346)
        self.assertEqual(mod.record_timing(timings, "clamped_s", 5.0, 4.0), 0.0)

        milestones = mod.parse_serial_timing_markers(
            "[   91.849876] reboot: Power down\n",
            "[    0.249556] drivers::virtio::blk: virtio-blk online\n"
            "[    0.295352] drivers::platform::live: platform: detected ACPI TPM2\n"
            "[    0.302990] drivers::platform::live: platform: verified philia093 handoff\n"
            "[    0.310982] elysia: Mounted x86_64 root FS (ext4fs)\n"
            "[    2.365786] process::exit: Init process (PID 1) exited cleanly with status 0\n",
        )
        self.assertEqual(milestones["desktop_poweroff_s"], 91.849876)
        self.assertEqual(milestones["elysia_virtio_blk_s"], 0.249556)
        self.assertEqual(milestones["elysia_tpm2_s"], 0.295352)
        self.assertEqual(milestones["elysia_philia_handoff_s"], 0.30299)
        self.assertEqual(milestones["elysia_root_mounted_s"], 0.310982)
        self.assertEqual(milestones["elysia_init_exit_s"], 2.365786)


if __name__ == "__main__":
    unittest.main()
