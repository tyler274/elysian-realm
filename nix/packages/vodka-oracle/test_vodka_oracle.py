"""Unit tests for vodka_oracle.py helpers."""

from __future__ import annotations

import unittest
from pathlib import Path

import vodka_oracle


class VodkaOracleTests(unittest.TestCase):
    def test_schema_constant_in_script(self) -> None:
        src = Path(vodka_oracle.__file__).read_text(encoding="utf-8")
        self.assertIn("elysian-vodka-oracle/v1", src)
        self.assertIn("SoftwareRenderer", src)

    def test_run_cmd_captures_stdout(self) -> None:
        proc = vodka_oracle.run_cmd(["echo", "vodka-ok"])
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "vodka-ok")


if __name__ == "__main__":
    unittest.main()
