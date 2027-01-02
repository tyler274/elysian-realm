#!/usr/bin/env python3
"""Offline unit tests for scripts/run-compositor-diff-perf.py."""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from io import StringIO
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent / "run-compositor-diff-perf.py"
SPEC = importlib.util.spec_from_file_location("run_compositor_diff_perf", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MOD
SPEC.loader.exec_module(MOD)


def _make_rgb_frame(width: int, height: int, fill: tuple[int, int, int]) -> bytes:
    return bytes(fill) * (width * height)


def _build_fixture(
    *,
    frame_a: bytes,
    frame_b: bytes,
    width: int = 8,
    height: int = 8,
    rect_mismatch: bool = False,
    cpu_submit_us: list[float] | None = None,
    allocator_provider: str = "elymalloc",
    omit_scenario: str | None = None,
) -> dict:
    a_b64 = base64.b64encode(frame_a).decode("ascii")
    b_b64 = base64.b64encode(frame_b).decode("ascii")
    std_rect = [{"x": 0, "y": 0, "width": 1920, "height": 1080}]
    alt_rect = [{"x": 0, "y": 0, "width": 1919, "height": 1080}]
    scenarios: dict[str, dict] = {}
    for spec in MOD.DIFF_SCENARIOS:
        if spec.scenario_id == omit_scenario:
            continue
        entry: dict = {"status": "Pass"}
        if spec.checks_rects:
            entry["ref_rects"] = std_rect
            entry["cand_rects"] = alt_rect if (rect_mismatch and spec.scenario_id == "quick_tile_layout") else std_rect
        if spec.checks_pixels:
            entry["frame_width"] = width
            entry["frame_height"] = height
            entry["ref_frame_rgb_b64"] = a_b64
            entry["cand_frame_rgb_b64"] = b_b64
        scenarios[spec.scenario_id] = entry

    return {
        "reference_compositor": "kwin_wayland",
        "scenarios": scenarios,
        "perf": {
            "allocator_provider": allocator_provider,
            "cpu_submit_us": cpu_submit_us if cpu_submit_us is not None else [180.0, 220.0, 260.0, 310.0, 420.0],
            "input_to_photon_ms": [7.2, 8.0, 9.1],
            "vrr_cadence_jitter_us": [90.0, 120.0, 150.0],
            "damage_reduction_ratio": 0.72,
            "direct_scanout_bypass_rate": 0.95,
            "elymalloc_rss_mib": 48.5,
        },
    }


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    old_out, old_err = sys.stdout, sys.stderr
    buf_out, buf_err = StringIO(), StringIO()
    try:
        sys.stdout, sys.stderr = buf_out, buf_err
        code = MOD.main(argv)
    finally:
        sys.stdout, sys.stderr = old_out, old_err
    return code, buf_out.getvalue(), buf_err.getvalue()


class CompositorDiffPerfTests(unittest.TestCase):
    def test_pixel_diff_and_ssim_identical_and_perturbed(self) -> None:
        ref = _make_rgb_frame(16, 16, (100, 120, 140))
        same = MOD.compute_pixel_diff_stats(ref, ref, 16, 16)
        self.assertEqual(same["diff_pixels"], 0)
        self.assertEqual(same["diff_pct"], 0.0)
        self.assertEqual(same["max_channel_diff"], 0)
        self.assertEqual(same["ssim"], 1.0)

        cand = bytearray(ref)
        for idx in range(0, 64 * 3, 3):
            cand[idx] = 240
            cand[idx + 1] = 10
            cand[idx + 2] = 10
        diff = MOD.compute_pixel_diff_stats(ref, bytes(cand), 16, 16)
        self.assertEqual(diff["diff_pixels"], 64)
        self.assertGreater(diff["diff_pct"], 20.0)
        self.assertEqual(diff["max_channel_diff"], 140)
        self.assertLess(diff["ssim"], 0.9)

        with self.assertRaises(ValueError):
            MOD.compute_pixel_diff_stats(ref, ref[:-3], 16, 16)

    def test_ppm_p6_parser_and_errors(self) -> None:
        header = b"P6\n# synthetic test image\n2 2\n255\n"
        pixels = bytes([255, 0, 0, 0, 255, 0, 0, 0, 255, 10, 20, 30])
        w, h, rgb = MOD.parse_ppm_p6(header + pixels)
        self.assertEqual((w, h), (2, 2))
        self.assertEqual(rgb, pixels)

        with self.assertRaises(ValueError):
            MOD.parse_ppm_p6(b"P3\n2 2\n255\n" + pixels)
        with self.assertRaises(ValueError):
            MOD.parse_ppm_p6(b"P6\n2 2\n65535\n" + pixels)

    def test_percentile_math(self) -> None:
        self.assertIsNone(MOD.compute_percentile([], 95.0))
        self.assertEqual(MOD.compute_percentile([42.0], 50.0), 42.0)
        samples = [100.0, 200.0, 300.0, 400.0, 500.0]
        self.assertAlmostEqual(MOD.compute_percentile(samples, 50.0), 300.0)
        self.assertAlmostEqual(MOD.compute_percentile(samples, 95.0), 480.0)
        self.assertAlmostEqual(MOD.compute_percentile(samples, 99.0), 496.0)

    def test_dry_run_emits_pending_live_for_all_scenarios(self) -> None:
        code, out, err = _run_cli(["--dry-run", "--reference", "weston"])
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual(report["provenance"], "dry_run")
        self.assertEqual(report["overall_status"], "PendingLive")
        self.assertEqual(report["reference_compositor"], "weston")
        self.assertEqual(len(report["scenarios"]), len(MOD.DIFF_SCENARIOS))
        for s in report["scenarios"]:
            self.assertEqual(s["status"], "PendingLive")
        for m in report["metrics"]:
            self.assertEqual(m["status"], "PendingLive")
            self.assertIsNone(m["value"])

    def test_offline_fixture_pass_json_and_markdown(self) -> None:
        frame = _make_rgb_frame(8, 8, (30, 60, 90))
        fixture = _build_fixture(frame_a=frame, frame_b=frame)
        with tempfile.TemporaryDirectory() as td:
            fx_path = Path(td) / "fixture.json"
            fx_path.write_text(json.dumps(fixture), encoding="utf-8")

            code, out, err = _run_cli(["--offline-fixture", str(fx_path), "--format", "json"])
            self.assertEqual(code, 0, err)
            report = json.loads(out)
            self.assertEqual(report["provenance"], "offline_fixture")
            self.assertEqual(report["overall_status"], "pass")
            self.assertTrue(report["elymalloc_provenance_ok"])

            md_code, md_out, md_err = _run_cli(
                ["--offline-fixture", str(fx_path), "--format", "markdown"]
            )
            self.assertEqual(md_code, 0, md_err)
            self.assertIn("## Differential Scenarios", md_out)
            self.assertIn("`cpu_submit_p95_us`", md_out)

    def test_offline_fixture_fails_on_pixel_rect_budget_and_allocator(self) -> None:
        frame_a = _make_rgb_frame(8, 8, (10, 20, 30))
        frame_b = _make_rgb_frame(8, 8, (200, 10, 10))
        with tempfile.TemporaryDirectory() as td:
            fx_path = Path(td) / "bad.json"

            fx_path.write_text(json.dumps(_build_fixture(frame_a=frame_a, frame_b=frame_b)), encoding="utf-8")
            code, out, _ = _run_cli(["--offline-fixture", str(fx_path)])
            self.assertEqual(code, 1)
            self.assertEqual(json.loads(out)["overall_status"], "fail")

            fx_path.write_text(
                json.dumps(_build_fixture(frame_a=frame_a, frame_b=frame_a, rect_mismatch=True)),
                encoding="utf-8",
            )
            code, out, _ = _run_cli(["--offline-fixture", str(fx_path)])
            self.assertEqual(code, 1)
            report = json.loads(out)
            qt = [s for s in report["scenarios"] if s["id"] == "quick_tile_layout"][0]
            self.assertEqual(qt["status"], "Fail")

            fx_path.write_text(
                json.dumps(_build_fixture(frame_a=frame_a, frame_b=frame_a, cpu_submit_us=[400.0, 520.0, 610.0])),
                encoding="utf-8",
            )
            code, out, _ = _run_cli(["--offline-fixture", str(fx_path)])
            self.assertEqual(code, 1)
            p95 = [m for m in json.loads(out)["metrics"] if m["id"] == "cpu_submit_p95_us"][0]
            self.assertEqual(p95["status"], "Fail")

            fx_path.write_text(
                json.dumps(_build_fixture(frame_a=frame_a, frame_b=frame_a, allocator_provider="glibc")),
                encoding="utf-8",
            )
            code, out, _ = _run_cli(["--offline-fixture", str(fx_path)])
            self.assertEqual(code, 1)
            self.assertFalse(json.loads(out)["elymalloc_provenance_ok"])

            fx_path.write_text(
                json.dumps(_build_fixture(frame_a=frame_a, frame_b=frame_a, omit_scenario="wp_presentation")),
                encoding="utf-8",
            )
            code, _, _ = _run_cli(["--offline-fixture", str(fx_path)])
            self.assertEqual(code, 1)

    def test_atomic_output_and_symlink_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_path = Path(td) / "report.json"
            code, _, err = _run_cli(["--dry-run", "--output", str(out_path)])
            self.assertEqual(code, 0, err)
            self.assertTrue(out_path.is_file())
            self.assertEqual(json.loads(out_path.read_text(encoding="utf-8"))["provenance"], "dry_run")

            sym_path = Path(td) / "sym.json"
            os.symlink(out_path, sym_path)
            code, _, _ = _run_cli(["--dry-run", "--output", str(sym_path)])
            self.assertEqual(code, 2)

            sym_fx = Path(td) / "sym_fx.json"
            os.symlink(out_path, sym_fx)
            code, _, _ = _run_cli(["--offline-fixture", str(sym_fx)])
            self.assertEqual(code, 2)

            real_ppm = Path(td) / "real.ppm"
            real_ppm.write_bytes(b"P6\n2 2\n255\n" + _make_rgb_frame(2, 2, (10, 20, 30)))
            sym_ppm = Path(td) / "sym.ppm"
            os.symlink(real_ppm, sym_ppm)
            fx_ppm = _build_fixture(frame_a=_make_rgb_frame(2, 2, (10, 20, 30)), frame_b=_make_rgb_frame(2, 2, (10, 20, 30)), width=2, height=2)
            sc = fx_ppm["scenarios"]["wl_surface_commit"]
            sc.pop("ref_frame_rgb_b64")
            sc.pop("cand_frame_rgb_b64")
            sc["ref_ppm"] = "sym.ppm"
            sc["cand_ppm"] = "real.ppm"
            fx_path = Path(td) / "fx_ppm_sym.json"
            fx_path.write_text(json.dumps(fx_ppm), encoding="utf-8")
            code, _, _ = _run_cli(["--offline-fixture", str(fx_path)])
            self.assertEqual(code, 2)

            sc["ref_ppm"] = "../escape.ppm"
            fx_path.write_text(json.dumps(fx_ppm), encoding="utf-8")
            code, _, _ = _run_cli(["--offline-fixture", str(fx_path)])
            self.assertEqual(code, 2)

    def test_live_mode_missing_binary_fails_closed(self) -> None:
        code, out, _ = _run_cli(
            [
                "--elysian-bin",
                "/nonexistent/elysian-kwin-missing",
                "--reference",
                "weston",
            ]
        )
        self.assertEqual(code, 2)
        report = json.loads(out)
        self.assertEqual(report["overall_status"], "blocked_missing_runtime")
        self.assertIn("/nonexistent/elysian-kwin-missing", report["missing_binaries"])


if __name__ == "__main__":
    unittest.main()
