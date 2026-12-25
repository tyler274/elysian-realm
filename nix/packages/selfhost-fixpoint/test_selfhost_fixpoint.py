"""Unit tests for selfhost_fixpoint."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import selfhost_fixpoint as fp


class SelfhostFixpointTest(unittest.TestCase):
    def _mk_tree(self, root: Path, payload: bytes) -> Path:
        root.mkdir(parents=True, exist_ok=True)
        (root / "bin").mkdir(exist_ok=True)
        exe = root / "bin" / "hello"
        exe.write_bytes(payload)
        exe.chmod(0o755)
        link = root / "bin" / "hi"
        if not link.exists():
            link.symlink_to("hello")
        return root

    def test_compare_identical_fixpoint_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            s1 = self._mk_tree(base / "s1", b"ELF-OK")
            s2 = self._mk_tree(base / "s2", b"ELF-OK")
            s3 = self._mk_tree(base / "s3", b"ELF-OK")
            rep = fp.compare_stages(s1, s2, s3)
            self.assertEqual(rep["status"], "pass")
            self.assertTrue(rep["stage1_eq_stage2"])
            self.assertTrue(rep["stage2_eq_stage3"])

    def test_compare_stage2_eq_stage3_diff_from_host(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            s1 = self._mk_tree(base / "s1", b"HOST")
            s2 = self._mk_tree(base / "s2", b"ELYOS")
            s3 = self._mk_tree(base / "s3", b"ELYOS")
            rep = fp.compare_stages(s1, s2, s3)
            self.assertEqual(rep["status"], "pass_stage2_stage3")
            self.assertFalse(rep["stage1_eq_stage2"])
            self.assertTrue(rep["stage2_eq_stage3"])

    def test_compare_stage2_ne_stage3_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            s1 = self._mk_tree(base / "s1", b"A")
            s2 = self._mk_tree(base / "s2", b"B")
            s3 = self._mk_tree(base / "s3", b"C")
            rep = fp.compare_stages(s1, s2, s3)
            self.assertEqual(rep["status"], "fail")

    def test_ladder_mode_reports_honest_xfail(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            ladder = base / "selfhost-ladder.json"
            ladder.write_text(
                json.dumps(
                    {
                        "steps": {
                            "cc_hello": {"status": "pass"},
                            "make_small": {"status": "pass"},
                            "cargo_offline": {"status": "fail", "detail": "ENOSYS clone3"},
                            "nix_store_version": {"status": "not_run"},
                            "nix_build_unsandboxed": {"status": "not_run"},
                            "nix_build_sandboxed": {"status": "not_run"},
                        }
                    }
                ),
                encoding="utf-8",
            )
            rep = fp.evaluate_ladder_mode(ladder, None, None, None)
            self.assertEqual(rep["status"], "xfail")
            self.assertEqual(rep["blocking_step"], "cargo_offline")
            self.assertIn("ENOSYS clone3", rep["reason"])

    def test_main_ladder_allow_xfail(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            ladder = base / "selfhost-ladder.json"
            out = base / "report.json"
            ladder.write_text(
                json.dumps({"steps": {"cc_hello": {"status": "fail", "detail": "missing ld"}}}),
                encoding="utf-8",
            )
            self.assertEqual(fp.main(["ladder", "--ladder", str(ladder), "--json-out", str(out)]), 1)
            self.assertEqual(
                fp.main(["ladder", "--ladder", str(ladder), "--allow-xfail", "--json-out", str(out)]),
                0,
            )
            saved = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(saved["status"], "xfail")
            self.assertEqual(saved["blocking_step"], "cc_hello")


if __name__ == "__main__":
    unittest.main()
