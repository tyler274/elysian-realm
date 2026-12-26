#!/usr/bin/env python3
"""Unit tests for scripts/verify-l1-dogfood.py."""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import unittest

_SPEC = importlib.util.spec_from_file_location(
    "verify_l1_dogfood",
    Path(__file__).resolve().parent / "verify-l1-dogfood.py",
)
assert _SPEC and _SPEC.loader
mod = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(mod)


def load_baseline() -> dict:
    p = Path(__file__).resolve().parent.parent / "tests" / "l1-dogfood-baseline.json"
    return json.loads(p.read_text(encoding="utf-8"))


class VerifyL1DogfoodTests(unittest.TestCase):
    def test_committed_baseline_passes(self) -> None:
        self.assertEqual(mod.validate_baseline(load_baseline()), [])

    def test_rejects_tmp_rpool_and_sibling_escape(self) -> None:
        for key, bad_val in [
            ("work_dir", "/tmp/w80d"),
            ("tmp_dir", "/rpool/nixos/tmp"),
            ("work_dir", "/agents/elysian/host/work-evil/x"),
            ("cargo_target_dir", "/agents/elysian/host/cache/../tmp"),
        ]:
            d = copy.deepcopy(load_baseline())
            d["environment"][key] = bad_val
            self.assertTrue(mod.validate_baseline(d), f"expected reject for {key}={bad_val}")

    def test_rejects_mounted_secrets_and_unverified_session_pass(self) -> None:
        d = copy.deepcopy(load_baseline())
        d["environment"]["host_secrets_mounted"] = True
        self.assertTrue(mod.validate_baseline(d))

        d2 = copy.deepcopy(load_baseline())
        d2["components"]["antigravity_ide"]["status"] = "pass"
        d2["components"]["antigravity_ide"]["l1_session_verified"] = False
        self.assertTrue(mod.validate_baseline(d2))

    def test_rejects_blocked_without_reason(self) -> None:
        d = copy.deepcopy(load_baseline())
        d["components"]["local_swarm"]["status"] = "env-blocked"
        d["components"]["local_swarm"]["reason"] = ""
        self.assertTrue(mod.validate_baseline(d))


if __name__ == "__main__":
    unittest.main()
