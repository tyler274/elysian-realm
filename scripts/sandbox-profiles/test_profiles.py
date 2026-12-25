#!/usr/bin/env python3
"""Unit tests for scripts/sandbox-profiles/profiles.py (DAB-1194)."""

from __future__ import annotations

import dataclasses
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import profiles  # noqa: E402


class SandboxProfilesTest(unittest.TestCase):
    def test_all_nine_canonical_profiles_valid_and_isolated(self) -> None:
        expected = {
            "elysian-fields",
            "elysia-kernel",
            "philia093-uefi",
            "elyld-elymalloc",
            "elysian-realm",
            "irontomb",
            "calibre-voicebox",
            "elysian-studio",
            "dabney-moe-website",
        }
        self.assertEqual(len(profiles.CANONICAL_PROFILES), 9)
        self.assertEqual({p.id for p in profiles.CANONICAL_PROFILES}, expected)
        for profile in profiles.CANONICAL_PROFILES:
            profiles.validate_profile(profile)
            self.assertEqual(profile.gpu_mode, "lavapipe")
            self.assertFalse(profile.sockets.allow_x11_socket)
            self.assertFalse(profile.sockets.allow_wayland_socket)
            self.assertFalse(profile.sockets.allow_primary_card)
            self.assertFalse(profile.sockets.allow_nix_daemon)

    def test_elysian_fields_components_and_gpu_opt_in(self) -> None:
        p = profiles.PROFILE_BY_ID["elysian-fields"]
        for comp in (
            "ElysianFields (Bevy 0.20.1 + AccessKit)",
            "hsr-catalog-*",
            "hsr-compiler",
            "hsr-render",
            "hsr-audio-mcp",
            "Voicebox",
        ):
            self.assertIn(comp, p.components)

        self.assertEqual(profiles.resolve_gpu_mode(p, "lavapipe"), "lavapipe")
        self.assertEqual(profiles.resolve_gpu_mode(p, "render-node"), "render-node")
        self.assertEqual(profiles.resolve_gpu_mode(p, "venus"), "venus")
        with self.assertRaises(profiles.ProfileValidationError):
            profiles.resolve_gpu_mode(p, "primary-card")

        rendered = profiles.render_profile(p, "venus")
        gpu_plan = rendered["gpu_plan"]
        self.assertEqual(gpu_plan["host_display_sockets"], [])
        self.assertEqual(gpu_plan["env"]["DISPLAY"], "")
        self.assertEqual(gpu_plan["env"]["WAYLAND_DISPLAY"], "")

    def test_rejects_leaks_and_traversal(self) -> None:
        base = profiles.PROFILE_BY_ID["elysia-kernel"]
        for bad in (
            dataclasses.replace(base, sockets=profiles.HostSocketPolicy(allow_x11_socket=True)),
            dataclasses.replace(base, sockets=profiles.HostSocketPolicy(allow_wayland_socket=True)),
            dataclasses.replace(base, sockets=profiles.HostSocketPolicy(allow_nix_daemon=True)),
            dataclasses.replace(base, gpu_mode="primary-card"),
            dataclasses.replace(base, gpu_mode="render-node"),
            dataclasses.replace(base, repo="/leading"),
            dataclasses.replace(base, repo="trailing/"),
            dataclasses.replace(base, repo="a/b/c"),
            dataclasses.replace(base, repo="../.."),
            dataclasses.replace(base, repo="./foo"),
            dataclasses.replace(base, repo="foo/.."),
            dataclasses.replace(base, repo="foo/.hidden"),
            dataclasses.replace(base, repo="foo/bar..baz"),
            dataclasses.replace(base, repo="a\\b"),
            dataclasses.replace(base, repo="a/b\x00c"),
            dataclasses.replace(base, repo="a/b;id"),
            dataclasses.replace(base, vcpus=0),
            dataclasses.replace(base, memory_mib=128),
            dataclasses.replace(base, components=()),
            dataclasses.replace(
                base,
                caches=profiles.SandboxCacheLayout(bevy="agents/elysian/cache/../escape"),
            ),
            dataclasses.replace(
                base,
                caches=profiles.SandboxCacheLayout(shaders="agents/elysian/cache/.zfs/snapshot"),
            ),
            dataclasses.replace(
                base,
                caches=profiles.SandboxCacheLayout(shaders="agents/elysian/cache/.ZFS/snapshot"),
            ),
        ):
            with self.assertRaises(profiles.ProfileValidationError):
                profiles.validate_profile(bad)

        self.assertTrue(profiles.is_valid_repo("tyler274/elysian-realm"))
        self.assertTrue(profiles.is_valid_repo("tyler274/repo.v2"))
        self.assertFalse(profiles.is_safe_rel_cache_path("/agents/elysian/cache"))
        self.assertFalse(profiles.is_safe_rel_cache_path("agents/elysian/cache_evil"))
        self.assertFalse(profiles.is_safe_rel_cache_path("agents/elysian/cache/a;id"))
        self.assertFalse(profiles.is_safe_rel_cache_path("agents/elysian/cache/./x"))
        self.assertFalse(profiles.is_safe_rel_cache_path("agents/elysian/cache/.zfs/snapshot"))
        self.assertFalse(profiles.is_safe_rel_cache_path("agents/elysian/cache/.ZFS/x"))
        self.assertFalse(profiles.is_safe_rel_cache_path("agents/elysian/cache/.Zfs"))

    def test_dx_budget_strict_and_bench_runs(self) -> None:
        self.assertEqual(
            profiles.evaluate_dx_budget(1000, 200, 999.9, 200.0),
            {"spawn": "pass", "rollback": "fail"},
        )
        self.assertEqual(
            profiles.evaluate_dx_budget(1000, 200, None, None),
            {"spawn": "unmeasured", "rollback": "unmeasured"},
        )

        p = profiles.PROFILE_BY_ID["elysian-fields"]
        bench = profiles.run_dx_latency_bench(p, iterations=2)
        self.assertEqual(bench["measurement_scope"], "local_tempdir_sim")
        self.assertIn("DAB-638", bench["hardware_note"])
        self.assertEqual(bench["budget_status"]["spawn"], "pass")
        self.assertEqual(bench["budget_status"]["rollback"], "pass")

    def test_materialize_cache_dirs_and_self_check(self) -> None:
        p = profiles.PROFILE_BY_ID["elysian-fields"]
        with tempfile.TemporaryDirectory() as tmp:
            created = profiles.materialize_cache_dirs(Path(tmp), p.caches)
            self.assertEqual(len(created), 6)
            for rel in created:
                self.assertTrue((Path(tmp) / rel).is_dir())

        check = profiles.run_self_check()
        self.assertEqual(check["status"], "ok")
        self.assertEqual(check["canonical_profile_count"], 9)
        self.assertIsNotNone(check["rust_source_cross_checked"])

    def test_materialize_cache_dirs_rejects_intra_root_audit_symlink(self) -> None:
        p = profiles.PROFILE_BY_ID["elysian-fields"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            audit_dir = root / "agents" / "elysian" / "audit"
            audit_dir.mkdir(parents=True)
            cache_dir = root / "agents" / "elysian" / "cache"
            cache_dir.mkdir(parents=True)
            (cache_dir / "bevy").symlink_to(audit_dir)
            with self.assertRaises(profiles.ProfileValidationError):
                profiles.materialize_cache_dirs(root, p.caches)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            audit_dir = root / "agents" / "elysian" / "audit"
            audit_dir.mkdir(parents=True)
            (root / "agents" / "elysian" / "cache").symlink_to(audit_dir)
            with self.assertRaises(profiles.ProfileValidationError):
                profiles.materialize_cache_dirs(root, p.caches)

    def test_cli_exit_codes(self) -> None:
        self.assertEqual(profiles.main(["--self-check"]), 0)
        self.assertEqual(profiles.main(["--profile", "elysia-kernel", "--gpu-mode", "venus"]), 2)
        self.assertEqual(
            profiles.main(["--profile", "elysian-fields", "--gpu-mode", "primary-card"]),
            2,
        )


if __name__ == "__main__":
    unittest.main()
