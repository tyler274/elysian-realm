#!/usr/bin/env python3
"""Integration validator for the M27 composed FPGA/EDA conformance corpus (DAB-1449)."""

from __future__ import annotations

import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parent.parent
BASELINE_PATH = ROOT / "tests" / "eda-conformance-baseline.json"
REQUIRED_HW_BLOCKED = {"usb_passthrough_non_storage", "physical_ultra96v2_hil"}


def validate_baseline(data: dict, repo_root: Path) -> list[str]:
    """Validate schema, floor arithmetic, crate presence, and honest blocked gates."""
    errors: list[str] = []
    if data.get("schema") != "elysian-eda-conformance-baseline/v1":
        errors.append(f"unexpected schema: {data.get('schema')}")
    floor = data.get("non_regressing_floor", {})
    crates = data.get("crates", {})
    if not isinstance(crates, dict) or not crates:
        return ["crates mapping must be non-empty"]

    passed_crates = 0
    failed_crates = 0
    total_passed = 0
    total_failed = 0

    for name, entry in crates.items():
        crate_dir = repo_root / "crates" / name
        if not (crate_dir / "Cargo.toml").is_file():
            errors.append(f"missing Cargo.toml for crate {name}")
        if not (crate_dir / "README.md").is_file():
            errors.append(f"missing README.md for crate {name}")
        status = entry.get("status")
        if status == "pass":
            passed_crates += 1
        elif status == "fail":
            failed_crates += 1
        else:
            errors.append(f"invalid status for {name}: {status}")
        total_passed += int(entry.get("passed", 0))
        total_failed += int(entry.get("failed", 0))

    if floor.get("crate_count") != len(crates):
        errors.append("non_regressing_floor.crate_count mismatch")
    if floor.get("crates_passed") != passed_crates:
        errors.append("non_regressing_floor.crates_passed mismatch")
    if floor.get("crates_failed") != failed_crates:
        errors.append("non_regressing_floor.crates_failed mismatch")
    if floor.get("tests_passed") != total_passed:
        errors.append("non_regressing_floor.tests_passed mismatch")
    if floor.get("tests_failed") != total_failed:
        errors.append("non_regressing_floor.tests_failed mismatch")
    if failed_crates != 0 or total_failed != 0:
        errors.append("baseline must not record failing crates or tests")

    hw_blocked = set(data.get("hardware_blocked_gates", []))
    missing_hw = sorted(REQUIRED_HW_BLOCKED - hw_blocked)
    if missing_hw:
        errors.append(f"missing honest hardware_blocked_gates: {missing_hw}")

    return errors


class FpgaCorpusE2ETests(unittest.TestCase):
    def test_committed_baseline_covers_all_23_fpga_eda_crates(self) -> None:
        data = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
        self.assertEqual(validate_baseline(data, ROOT), [])
        self.assertGreaterEqual(data["non_regressing_floor"]["crate_count"], 23)
        self.assertGreaterEqual(data["non_regressing_floor"]["tests_passed"], 122)
        for required in ("elysian-hw-formal", "elysian-sim", "elysian-sta", "elysian-zed-fpga"):
            self.assertIn(required, data["crates"])
        self.assertIn("yosys", data.get("env_blocked_external_oracles", []))

    def test_rejects_floor_drift_and_dropped_hw_blocked_gate(self) -> None:
        data = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
        tampered = json.loads(json.dumps(data))
        tampered["non_regressing_floor"]["tests_passed"] = 999
        tampered["hardware_blocked_gates"] = []
        errs = validate_baseline(tampered, ROOT)
        self.assertTrue(any("tests_passed mismatch" in e for e in errs))
        self.assertTrue(any("hardware_blocked_gates" in e for e in errs))


if __name__ == "__main__":
    unittest.main()
