#!/usr/bin/env python3
"""Unit tests for media-drm-hdcp-oracle sandbox validation."""

import unittest

from oracle import validate_cdm_sandbox


class TestMediaDrmOracle(unittest.TestCase):
    def _clean(self) -> dict:
        return {
            "schema": "elysian-media-drm-sandbox/v1",
            "cdm_dir_mode": "ro",
            "allow_dri_render": True,
            "allow_pipewire": True,
            "allow_wayland": True,
            "deny_paths": ["~/.ssh", "/etc/shadow", "/var/lib/sbctl"],
            "widevine_unfree_allowed": False,
            "widevine_enabled": False,
        }

    def test_clean_policy_passes(self) -> None:
        self.assertEqual(validate_cdm_sandbox(self._clean()), [])

    def test_rejects_rw_cdm_and_missing_deny_and_unfree_bypass(self) -> None:
        bad = self._clean()
        bad["cdm_dir_mode"] = "rw"
        bad["deny_paths"] = ["~/.ssh"]
        bad["widevine_enabled"] = True
        errs = validate_cdm_sandbox(bad)
        self.assertTrue(any("cdm_dir_mode" in e for e in errs))
        self.assertTrue(any("deny_paths" in e for e in errs))
        self.assertTrue(any("widevine_unfree_allowed" in e for e in errs))


if __name__ == "__main__":
    unittest.main()
