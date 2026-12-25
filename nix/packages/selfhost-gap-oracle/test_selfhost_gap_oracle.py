#!/usr/bin/env python3
"""Unit tests for `selfhost_gap_oracle` (`DAB-782`)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import selfhost_gap_oracle as mod  # noqa: E402


class SelfhostGapOracleTests(unittest.TestCase):
    def test_parse_serial_and_trace_hints(self) -> None:
        sample = "\n".join(
            [
                "booting...",
                "PASS cc_hello",
                "PASS make_small",
                "Unsupported syscall=io_uring_setup",
                "FAIL cargo_offline: rc=101",
                "PASS nix_store_version",
                "ENOSYS unshare CLONE_NEWUSER",
                "FAIL nix_build_sandboxed: rc=1",
                "Unhandled syscall nr=201",
            ]
        )
        rep = mod.parse_serial_ladder(sample)
        self.assertEqual(rep["steps_passed"], 3)
        self.assertEqual(rep["steps_total"], len(mod.LADDER_STEPS))
        self.assertEqual(rep["passed_steps"], ["cc_hello", "make_small", "nix_store_version"])
        self.assertEqual(rep["steps"]["cargo_offline"]["trace_hints"], ["Unsupported syscall=io_uring_setup"])
        self.assertEqual(rep["steps"]["nix_build_sandboxed"]["trace_hints"], ["ENOSYS unshare CLONE_NEWUSER"])
        self.assertEqual(rep["steps"]["cc_hello"]["trace_hints"], [])
        self.assertEqual(rep["steps"]["nix_store_version"]["trace_hints"], [])

    def test_ratchet_monotonic(self) -> None:
        base = {"schema": mod.SCHEMA, "steps_passed": 3, "steps_total": 9}
        self.assertEqual(mod.check_ratchet({"schema": mod.SCHEMA, "steps_passed": 3}, base), [])
        self.assertEqual(mod.check_ratchet({"schema": mod.SCHEMA, "steps_passed": 4}, base), [])
        self.assertTrue(mod.check_ratchet({"schema": mod.SCHEMA, "steps_passed": 2}, base))

    def test_emit_script_contains_all_steps(self) -> None:
        script = mod.build_guest_ladder_script()
        for step in mod.LADDER_STEPS:
            self.assertIn(step, script)


if __name__ == "__main__":
    unittest.main()
