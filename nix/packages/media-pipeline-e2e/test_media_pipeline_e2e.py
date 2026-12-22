"""Unit tests for media_pipeline_e2e math, sync drift, and leak-soak gates."""

from __future__ import annotations

import math
import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import media_pipeline_e2e as e2e  # noqa: E402


class TestMediaPipelineE2e(unittest.TestCase):
    def test_rms_and_aligned_snr_math(self) -> None:
        self.assertLess(e2e.compute_rms_dbfs([0, 0, 0, 0]), -100.0)
        tone = [int(16000.0 * math.sin(2.0 * math.pi * i / 32.0)) for i in range(640)]
        rms = e2e.compute_rms_dbfs(tone)
        self.assertGreater(rms, -15.0)
        self.assertLess(rms, 0.0)
        # Identical signal yields lossless SNR ceiling.
        self.assertEqual(e2e.compute_aligned_snr_db(tone, tone, max_lag=4, channels=1), 120.0)
        # Shifted signal (simulating Opus pre-skip) still aligns cleanly.
        shifted = [0] * 12 + tone[:-12]
        self.assertGreater(e2e.compute_aligned_snr_db(tone, shifted, max_lag=32, channels=1), 10.0)

    def test_av_sync_drift_gate_fails_closed(self) -> None:
        ok, drift = e2e.verify_av_sync_drift(2.000, 2.012)
        self.assertTrue(ok)
        self.assertAlmostEqual(drift, 12.0, places=2)

        bad, drift_bad = e2e.verify_av_sync_drift(2.000, 2.025)
        self.assertFalse(bad)
        self.assertGreaterEqual(drift_bad, 20.0)

        nan_ok, _ = e2e.verify_av_sync_drift(float("nan"), 2.0)
        self.assertFalse(nan_ok)

    def test_soak_gate_catches_fd_and_rss_leaks(self) -> None:
        clean = e2e.evaluate_soak_samples([30000.0 + (i % 2) * 4.0 for i in range(24)], [6] * 24)
        self.assertTrue(clean["ok"])
        self.assertEqual(clean["fd_delta"], 0)

        fd_leak = e2e.evaluate_soak_samples([30000.0] * 24, [6] * 23 + [7])
        self.assertFalse(fd_leak["ok"])
        self.assertEqual(fd_leak["fd_delta"], 1)

        rss_leak = e2e.evaluate_soak_samples([30000.0 + i * 512.0 for i in range(24)], [6] * 24)
        self.assertFalse(rss_leak["ok"])
        self.assertGreater(rss_leak["rss_slope_kib_per_cycle"], 256.0)

        too_short = e2e.evaluate_soak_samples([1.0], [5])
        self.assertFalse(too_short["ok"])


if __name__ == "__main__":
    unittest.main()
