#!/usr/bin/env python3
"""Unit tests for the Elysian Fields + ElyOS sandbox dogfooding harness."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import dogfood  # noqa: E402


class SandboxDogfoodTests(unittest.TestCase):
    def test_full_suite_passes_and_meets_latency_targets(self) -> None:
        report = dogfood.run_dogfood_suite()
        self.assertEqual(report["schema"], dogfood.SCHEMA)
        self.assertEqual(report["backend"], "ephemeral_dir_sim")
        self.assertEqual(report["live_zfs_status"], "[hardware-blocked: DAB-638]")
        self.assertTrue(report["all_pass"])
        ids = [p["profile_id"] for p in report["profiles"]]
        self.assertEqual(ids, ["elysian-fields", "elysia-kernel"])
        for p in report["profiles"]:
            self.assertEqual(p["terminal_phase"], "reaped")
            self.assertTrue(p["integrity_ok"])
            self.assertTrue(p["targets_met"]["spawn_under_1000ms"])
            self.assertTrue(p["targets_met"]["rollback_under_200ms"])
            self.assertEqual(p["spool_mode_octal"], "0o1733")
            self.assertTrue(all(p["security_checks"].values()))
        self.assertGreaterEqual(len(report["friction_log"]), 3)

    def test_validators_reject_traversal_zfs_and_shell(self) -> None:
        for bad in ("", "-bad", "bad-", "a--b", "Upper", "../x", "a/b", "w;id", "w\x00x"):
            with self.assertRaises(dogfood.DogfoodError):
                dogfood.validate_worker_id(bad)
        for bad in ("", ".zfs", ".ZFS", ".hidden", "-flag", "a..b", "a/b", "a@b", "s;id"):
            with self.assertRaises(dogfood.DogfoodError):
                dogfood.validate_snapshot_label(bad)
        for bad_cid in (0, 1, 2, 99, 0xFFFF_FFFF, True, -1):
            with self.assertRaises(dogfood.DogfoodError):
                dogfood.validate_vsock_cid(bad_cid)  # type: ignore[arg-type]

    def test_safe_resolve_under_blocks_symlink_and_traversal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dogfood-sec-") as td:
            root = Path(td) / "root"
            sibling = Path(td) / "root2"
            root.mkdir()
            sibling.mkdir()
            secret = sibling / "secret.txt"
            secret.write_text("nope", encoding="utf-8")
            link = root / "escape"
            os.symlink(secret, link)
            for bad in ("", "/etc/passwd", "../root2/secret.txt", "a//b", "a/.zfs/snapshot/s1", "a\\b", "escape", "a\nb"):
                with self.assertRaises(dogfood.DogfoodError):
                    dogfood.safe_resolve_under(root, bad)
            ok = dogfood.safe_resolve_under(root, "workspace/src/main.rs")
            self.assertTrue(str(ok).startswith(str(root.resolve()) + os.sep))

    def test_enforce_host_isolation_fails_closed(self) -> None:
        base = dogfood.DEFAULT_PROFILES["elysian-fields"]
        dogfood.enforce_host_isolation(base)
        for field in ("allow_x11_socket", "allow_wayland_socket", "allow_nix_daemon", "allow_primary_card"):
            mutated = dogfood.ProfileSpec(**{**base.__dict__, field: True})
            with self.assertRaises(dogfood.DogfoodError):
                dogfood.enforce_host_isolation(mutated)

    def test_probe_lavapipe_icd_handles_valid_malformed_and_missing(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dogfood-icd-") as td:
            d = Path(td)
            lib = d / "libvulkan_lvp.so"
            lib.write_bytes(b"")
            good = d / "good.json"
            good.write_text(json.dumps({"ICD": {"api_version": "1.4.363", "library_path": str(lib)}}), encoding="utf-8")
            res = dogfood.probe_lavapipe_icd((str(good),))
            self.assertTrue(res["found"])
            self.assertTrue(res["library_exists"])
            self.assertEqual(res["api_version"], "1.4.363")

            bad = d / "bad.json"
            bad.write_text("{not-json", encoding="utf-8")
            res_bad = dogfood.probe_lavapipe_icd((str(bad),))
            self.assertFalse(res_bad["found"])

            res_miss = dogfood.probe_lavapipe_icd((str(d / "missing.json"),))
            self.assertFalse(res_miss["found"])

    def test_unknown_profile_returns_exit_2(self) -> None:
        rc = dogfood.main(["--profile", "nonexistent"])
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
