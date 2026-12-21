#!/usr/bin/env python3
"""Unit tests for `bringup_summary_adapter.py` (schema validation, tamper rejection, ingestion)."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import tempfile
import unittest

from bringup_summary_adapter import (
    EXPECTED_PROBES,
    LIVE_BRINGUP_SCHEMA,
    GUEST_PROBE_SCHEMA,
    REQUIRED_PHASES,
    ingest_live_bringup_summary,
    validate_live_bringup_summary,
)

SHA_A = "a" * 64
SHA_B = "b" * 64


def _make_valid_summary(cycles: int = 3) -> dict:
    cycle_list = []
    for i in range(1, cycles + 1):
        probes = [
            {
                "name": name,
                "status": "pass",
                "detail": f"{name} ok",
                "data": {"iommu_group_count": 10} if name == "nvme_pcie_enum" else {},
            }
            for name in EXPECTED_PROBES
        ]
        phases = {pname: {"status": "pass", "duration_ms": 1000.0} for pname in REQUIRED_PHASES}
        phases["phase4_guest_hw_probe"]["probe_report"] = {
            "schema": GUEST_PROBE_SCHEMA,
            "read_only": False,
            "probes": probes,
            "counts": {"pass": len(probes), "fail": 0, "skip": 0, "total": len(probes)},
            "accounting_ok": True,
            "overall": {"verdict": "pass", "exit_code": 0},
        }
        phases["phase5_anticlobber_and_cleanup"].update(
            {
                "decoy_sha256_before": SHA_A,
                "decoy_sha256_after": SHA_A,
                "anti_clobber_ok": True,
            }
        )
        cycle_list.append(
            {
                "cycle": i,
                "status": "pass",
                "duration_ms": 68000.0,
                "phases": phases,
                "screenshots": {
                    "live_usb": {
                        "png": f"/tmp/cycle-{i}-liveusb.png",
                        "width": 1280,
                        "height": 800,
                        "bytes": 9187,
                        "sha256": SHA_A,
                        "non_blank": True,
                    },
                    "installed_boot": {
                        "png": f"/tmp/cycle-{i}-installed.png",
                        "width": 1280,
                        "height": 800,
                        "bytes": 5261,
                        "sha256": SHA_A,
                        "non_blank": True,
                    },
                },
            }
        )
    return {
        "schema": LIVE_BRINGUP_SCHEMA,
        "total_cycles": cycles,
        "passed_cycles": cycles,
        "iommu_enabled": True,
        "decoy_agents_sha256_initial": SHA_A,
        "read_only_host": True,
        "host_devices_touched": [],
        "cycles": cycle_list,
        "overall": {"verdict": "pass", "exit_code": 0},
    }


class LiveBringupAdapterTests(unittest.TestCase):
    def test_valid_3cycle_summary_passes_and_ingests(self) -> None:
        summary = _make_valid_summary(3)
        self.assertEqual(validate_live_bringup_summary(summary), [])
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "summary.json"
            p.write_text(json.dumps(summary), encoding="utf-8")
            res = ingest_live_bringup_summary(p)
        self.assertEqual(res["oracle"], "cyrene-vm-e2e-soak")
        self.assertEqual(res["verdict"], "pass")
        self.assertEqual(res["rc"], 0)
        self.assertEqual(res["artifact"]["iommu_group_count"], 10)
        self.assertEqual(res["artifact"]["probes_per_cycle"], ["9/9", "9/9", "9/9"])
        self.assertTrue(res["artifact"]["anti_clobber_ok"])
        self.assertEqual(len(res["artifact"]["screenshots"]), 6)

    def test_rejects_decoy_hash_mismatch_and_bool_as_int(self) -> None:
        tampered = _make_valid_summary(1)
        p5 = tampered["cycles"][0]["phases"]["phase5_anticlobber_and_cleanup"]
        p5["decoy_sha256_after"] = SHA_B
        errs = validate_live_bringup_summary(tampered)
        self.assertTrue(any("anti_clobber_ok" in e for e in errs))

        bool_int = _make_valid_summary(1)
        bool_int["total_cycles"] = True
        errs = validate_live_bringup_summary(bool_int)
        self.assertTrue(any("total_cycles" in e for e in errs))

    def test_rejects_blank_screenshot_and_probe_misaccounting(self) -> None:
        blank = _make_valid_summary(1)
        blank["cycles"][0]["screenshots"]["live_usb"]["non_blank"] = False
        errs = validate_live_bringup_summary(blank)
        self.assertTrue(any("non_blank" in e for e in errs))

        mis = copy.deepcopy(_make_valid_summary(1))
        mis["cycles"][0]["phases"]["phase4_guest_hw_probe"]["probe_report"]["counts"]["pass"] = 8
        errs = validate_live_bringup_summary(mis)
        self.assertTrue(any("counts.pass" in e for e in errs))

    def test_rejects_host_device_touch_and_missing_file_fails_closed(self) -> None:
        bad = _make_valid_summary(1)
        bad["host_devices_touched"] = ["/dev/nvme0n1"]
        errs = validate_live_bringup_summary(bad)
        self.assertTrue(any("host_devices_touched" in e for e in errs))

        with tempfile.TemporaryDirectory() as td:
            res = ingest_live_bringup_summary(Path(td) / "missing.json")
        self.assertEqual(res["verdict"], "fail")
        self.assertEqual(res["rc"], 1)

    def test_missing_as_skipped_emits_honest_skip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            res = ingest_live_bringup_summary(Path(td) / "missing.json", missing_as_skipped=True)
        self.assertEqual(res["verdict"], "skipped:hardware-required")
        self.assertIsNone(res["rc"])
        self.assertEqual(res["artifact"]["errors"], [])

    def test_valid_failing_summary_ingests_as_fail_without_schema_errors(self) -> None:
        failing = _make_valid_summary(1)
        c0 = failing["cycles"][0]
        p5 = c0["phases"]["phase5_anticlobber_and_cleanup"]
        p5["decoy_sha256_after"] = SHA_B
        p5["anti_clobber_ok"] = False
        p5["status"] = "fail"
        c0["status"] = "fail"
        failing["passed_cycles"] = 0
        failing["overall"] = {"verdict": "fail", "exit_code": 1}
        self.assertEqual(validate_live_bringup_summary(failing), [])
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "summary.json"
            p.write_text(json.dumps(failing), encoding="utf-8")
            res = ingest_live_bringup_summary(p)
        self.assertEqual(res["verdict"], "fail")
        self.assertEqual(res["rc"], 1)
        self.assertFalse(res["artifact"]["anti_clobber_ok"])
        self.assertEqual(res["artifact"]["errors"], [])


if __name__ == "__main__":
    unittest.main()
