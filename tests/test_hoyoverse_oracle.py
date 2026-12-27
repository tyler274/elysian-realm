#!/usr/bin/env python3
"""Offline validator for tests/hoyoverse-win-compat-baseline.json."""

from __future__ import annotations

import json
import pathlib
import re
import unittest

BASELINE_PATH = pathlib.Path(__file__).resolve().parent / "hoyoverse-win-compat-baseline.json"

EXPECTED_PROFILES = [
    "anime-game-launcher",
    "anime-games-launcher",
    "honkers-railway-launcher",
    "honkers-launcher",
    "sleepy-launcher",
    "wavey-launcher",
]

EXPECTED_CHECKS = [
    "ntsync_unity_jobsystem_waits",
    "fast_veh_dual_gs_il2cpp_gc",
    "vk_gpl_shader_cache_confined",
    "drm_hdr10_vrr_pointer_lock",
    "media_foundation_pipewire_zero_xruns",
    "dualsense_xinput_hidraw_hotplug",
    "zfs_case_insensitive_prefix",
    "gtk4_tls_http2_launcher_net",
    "authentic_m7_15_lockdown_visibility",
]


class TestHoyoverseBaseline(unittest.TestCase):
    def setUp(self) -> None:
        self.raw = BASELINE_PATH.read_text(encoding="utf-8")
        self.data = json.loads(self.raw)

    def test_schema_integrity_and_firewall(self) -> None:
        self.assertEqual(self.data["schema"], "hoyoverse-win-compat-baseline/v1")
        self.assertEqual(self.data["ticket"], "DAB-1861")
        self.assertEqual(self.data["crate"], "elysian-hoyoverse-oracle")
        self.assertEqual(self.data["license"], "MIT OR Apache-2.0")
        self.assertFalse(self.data["anti_cheat_bypass"])
        self.assertTrue(self.data["authentic_m7_15_lockdown"])
        self.assertFalse(self.data["gpl3_aagl_code_copied"])
        self.assertFalse(self.data["copyrighted_assets_committed"])
        self.assertEqual(self.data["launcher_profiles"], EXPECTED_PROFILES)

    def test_mode1_mode2_and_hardware_honesty(self) -> None:
        m1 = self.data["mode1_synthetic"]
        self.assertEqual(m1["status"], "passed")
        self.assertEqual(m1["profiles_checked"], 6)
        self.assertEqual(m1["passed"], 9)
        self.assertEqual(m1["total"], 9)
        self.assertEqual(m1["pass_bps"], 10000)
        self.assertEqual([c["name"] for c in m1["checks"]], EXPECTED_CHECKS)
        for c in m1["checks"]:
            self.assertEqual(c["status"], "passed")

        m2 = self.data["mode2_external_blackbox"]
        self.assertEqual(m2["status"], "skipped_absent")
        self.assertEqual(m2["shader_cache_root"], "/agents/elysian/host/cache/")
        self.assertEqual(m2["zfs_prefix_root"], "agents/elysian/")
        self.assertTrue(m2["requires_case_insensitive_zfs"])

        hw = self.data["physical_hardware"]
        for key in ("rtx_4090_10de_2684_hdr_vrr", "dualsense_hidraw_silicon"):
            self.assertEqual(hw[key]["status"], "hardware_blocked")
            self.assertEqual(hw[key]["ref"], "DAB-638")

    def test_sanitized_no_secrets_or_legacy_names(self) -> None:
        self.assertNotIn("\u2014", self.raw)
        self.assertNotIn("\u2013", self.raw)
        self.assertIsNone(re.search(r"coda", self.raw, re.I))
        self.assertIsNone(re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", self.raw))


if __name__ == "__main__":
    unittest.main()
