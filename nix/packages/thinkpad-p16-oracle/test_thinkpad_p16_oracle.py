#!/usr/bin/env python3
"""Offline unit tests for the Lenovo ThinkPad P16 Gen 2 Stage 4B oracle."""

from __future__ import annotations

import json
import os
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import elysian_thinkpad_p16_oracle as oracle  # noqa: E402


class TestThinkPadP16Oracle(unittest.TestCase):
    def test_inventory_matches_profile_spec(self) -> None:
        inv = oracle.cmd_inventory()
        self.assertEqual(inv["schema"], "elysian-thinkpad-p16-oracle/v1")
        self.assertEqual(inv["sku"], "21FA002TUS")
        self.assertEqual(inv["gate_count"], len(oracle.GATES))
        self.assertTrue(inv["read_only"])
        self.assertFalse(inv["secrets_read"])
        self.assertEqual(inv["mutated_paths"], [])
        self.assertEqual(inv["hardware_manifest"]["cpu"]["model"], "Intel Core i7-13700HX")
        self.assertEqual(inv["hardware_manifest"]["gpu"]["igpu"]["bus_id"], "PCI:0:2:0")
        self.assertEqual(inv["hardware_manifest"]["gpu"]["dgpu"]["bus_id"], "PCI:1:0:0")
        self.assertEqual(inv["hardware_manifest"]["audio"], "Realtek ALC3306 HDA")

    def test_plan_reports_honest_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = pathlib.Path(td) / "plan.json"
            rc = oracle.main(["plan", "--out", str(out), "--quiet"])
            self.assertEqual(rc, 2)
            payload = json.loads(out.read_text(encoding="utf-8"))
            self.assertTrue(payload["accounting_ok"])
            self.assertEqual(payload["overall"]["verdict"], "incomplete")
            self.assertEqual(payload["summary"]["skipped"], len(oracle.GATES))
            self.assertEqual(payload["summary"]["pass"], 0)
            self.assertEqual(oracle.validate_report(payload), [])

    def test_self_test_synthetic_fixture_and_negative_case(self) -> None:
        payload = oracle.cmd_self_test()
        self.assertTrue(payload["self_test_ok"])
        self.assertTrue(payload["accounting_ok"])
        self.assertTrue(payload["self_test_checks"]["synthetic_p16_fixture_ok"])
        self.assertTrue(payload["self_test_checks"]["negative_empty_root_zero_false_pass"])
        # Honest: memory DIMM speed and Opal2 require privileged probes, so self-test verdict is incomplete.
        self.assertEqual(payload["overall"]["verdict"], "incomplete")
        self.assertEqual(payload["summary"]["pass"], 11)
        self.assertEqual(payload["summary"]["skipped"], 2)
        self.assertEqual(payload["summary"]["fail"], 0)
        self.assertEqual(oracle.validate_report(payload), [])

    def test_strict_target_fails_on_non_p16_host(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sys_root = pathlib.Path(td) / "sys"
            proc_root = pathlib.Path(td) / "proc"
            dmi = sys_root / "class" / "dmi" / "id"
            dmi.mkdir(parents=True)
            proc_root.mkdir(parents=True)
            (dmi / "sys_vendor").write_text("Micro-Star International Co., Ltd.\n", encoding="utf-8")
            (dmi / "product_name").write_text("MS-7E59\n", encoding="utf-8")
            (proc_root / "cpuinfo").write_text(
                "processor\t: 0\nmodel name\t: AMD Ryzen 9 9950X3D\nflags\t\t: fpu\n",
                encoding="utf-8",
            )
            non_strict = oracle.probe_roots(sys_root, proc_root)
            self.assertEqual(non_strict["overall"]["verdict"], "incomplete")
            self.assertEqual(non_strict["summary"]["pass"], 0)
            self.assertFalse(non_strict["target_matched"])

            strict = oracle.probe_roots(sys_root, proc_root, strict_target=True)
            self.assertEqual(strict["overall"]["verdict"], "fail")
            self.assertEqual(strict["summary"]["fail"], 1)
            self.assertEqual(strict["results"][0]["id"], "dmi-thinkpad-p16-gen2")
            self.assertEqual(strict["results"][0]["status"], "fail")

    def test_hidpi_calculation_wqxga_16in(self) -> None:
        rec = oracle.compute_hidpi_recommendation(2560, 1600, 16.0)
        self.assertAlmostEqual(rec["ppi"], 188.7, places=1)
        self.assertEqual(rec["recommended_wayland_scale"], 2.0)
        self.assertEqual(rec["recommended_integer_scale"], 2)
        self.assertEqual(rec["logical_resolution_recommended"], "1280x800")

        with self.assertRaises(ValueError):
            oracle.compute_hidpi_recommendation(0, 1600, 16.0)

    def test_validate_rejects_missing_overall_and_tampered_summary(self) -> None:
        valid = oracle.cmd_plan()
        self.assertEqual(oracle.validate_report(valid), [])

        missing_overall = dict(valid)
        del missing_overall["overall"]
        errs = oracle.validate_report(missing_overall)
        self.assertTrue(any("overall must be a dict" in e for e in errs))

        bad_overall = dict(valid)
        bad_overall["overall"] = "pass"
        errs = oracle.validate_report(bad_overall)
        self.assertTrue(any("overall must be a dict" in e for e in errs))

        tampered = dict(valid)
        tampered["summary"] = {"pass": 13, "fail": 0, "skipped": 0}
        errs = oracle.validate_report(tampered)
        self.assertTrue(any("summary mismatch" in e for e in errs))

        fake_pass = dict(valid)
        fake_pass["scope"] = "synthetic-fixture-only"
        fake_pass["results"] = [{"id": g["id"], "status": "pass"} for g in oracle.GATES]
        fake_pass["summary"] = {"pass": 13, "fail": 0, "skipped": 0}
        fake_pass["overall"] = {"verdict": "pass", "total": 13}
        errs = oracle.validate_report(fake_pass)
        self.assertTrue(any("must not claim bare-metal" in e for e in errs))

    def test_validate_rejects_mutated_or_secret_reading_report(self) -> None:
        bad = oracle.cmd_plan()
        bad["read_only"] = False
        bad["secrets_read"] = True
        bad["mutated_paths"] = ["/dev/nvme0n1"]
        errs = oracle.validate_report(bad)
        self.assertTrue(any("read_only" in e for e in errs))
        self.assertTrue(any("secrets_read" in e for e in errs))
        self.assertTrue(any("mutated_paths" in e for e in errs))

    def test_path_guards_block_symlinks_and_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            real_file = pathlib.Path(td) / "real.json"
            real_file.write_text("{}", encoding="utf-8")
            link = pathlib.Path(td) / "link.json"
            os.symlink(real_file, link)

            with self.assertRaises(ValueError):
                oracle.validate_safe_output_path(str(link))
            with self.assertRaises(ValueError):
                oracle.validate_safe_read_path(str(link))
            with self.assertRaises(ValueError):
                oracle.validate_safe_root_dir(str(link), "sys-root")

            with self.assertRaises(ValueError):
                oracle.validate_safe_output_path("/tmp/sbctl/keys/db.key")
            with self.assertRaises(ValueError):
                oracle.validate_safe_read_path("/tmp/private-cert.pem")

    def test_probe_detects_missing_hybrid_gpu_driver_and_bad_cpu(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sys_root, proc_root = oracle.populate_synthetic_p16_fixture(pathlib.Path(td))
            # Break Intel iGPU driver binding -> must fail, never pass.
            os.unlink(sys_root / "bus" / "pci" / "devices" / oracle.EXPECTED_INTEL_PCI_SLOT / "driver")
            # Drop mem_sleep s2idle default -> power gate must fail.
            (sys_root / "power" / "mem_sleep").write_text("s2idle [deep]\n", encoding="utf-8")
            # Remove one TB4 domain -> tb4 gate must fail.
            (sys_root / "bus" / "thunderbolt" / "devices" / "domain1").rmdir()

            report = oracle.probe_roots(sys_root, proc_root)
            by_id = {r["id"]: r["status"] for r in report["results"]}
            self.assertEqual(report["overall"]["verdict"], "fail")
            self.assertEqual(by_id["gpu-intel-uhd-igpu"], "fail")
            self.assertEqual(by_id["power-s0ix-thinkpad-ec"], "fail")
            self.assertEqual(by_id["tb4-usb4-sd-express"], "fail")
            self.assertEqual(oracle.validate_report(report), [])

    def test_dmi_never_exposes_serial_or_uuid(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sys_root, proc_root = oracle.populate_synthetic_p16_fixture(pathlib.Path(td))
            dmi = sys_root / "class" / "dmi" / "id"
            (dmi / "product_serial").write_text("FAKE-SERIAL-SHOULD-NOT-LEAK\n", encoding="utf-8")
            (dmi / "product_uuid").write_text("00000000-0000-0000-0000-000000000000\n", encoding="utf-8")
            report = oracle.probe_roots(sys_root, proc_root)
            blob = json.dumps(report)
            self.assertNotIn("FAKE-SERIAL-SHOULD-NOT-LEAK", blob)
            self.assertNotIn("product_uuid", blob)

    def test_validate_cli_subcommand(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            plan_path = pathlib.Path(td) / "plan.json"
            self.assertEqual(oracle.main(["plan", "--out", str(plan_path), "--quiet"]), 2)
            self.assertEqual(oracle.main(["validate", "--report", str(plan_path), "--quiet"]), 0)

            bad_path = pathlib.Path(td) / "bad.json"
            bad_path.write_text('{"schema":"wrong"}\n', encoding="utf-8")
            self.assertEqual(oracle.main(["validate", "--report", str(bad_path), "--quiet"]), 1)


if __name__ == "__main__":
    unittest.main()
