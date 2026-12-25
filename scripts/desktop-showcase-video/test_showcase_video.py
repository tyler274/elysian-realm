#!/usr/bin/env python3
"""Unit tests for desktop showcase video helpers and safety guards."""

from __future__ import annotations

import math
from pathlib import Path
import struct
import sys
import tempfile
import unittest
import wave

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from media_utils import (  # noqa: E402
    MANIFEST_SCHEMA,
    analyze_wav,
    build_concat_script,
    check_safe_output_path,
    compute_frame_motion,
    validate_manifest,
)


def _write_wav(path: Path, samples: list[int], rate: int = 8000, channels: int = 1) -> None:
    with wave.open(str(path), "wb") as wf:
        wf.setnchannels(channels)
        wf.setsampwidth(2)
        wf.setframerate(rate)
        wf.writeframes(struct.pack(f"<{len(samples)}h", *samples))


class ShowcaseVideoTests(unittest.TestCase):
    def test_analyze_wav_detects_silence_vs_tone(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            silent = Path(td) / "silent.wav"
            _write_wav(silent, [0] * 4000)
            s_stats = analyze_wav(silent)
            self.assertFalse(s_stats["non_silent"])
            self.assertEqual(s_stats["peak_abs"], 0)

            tone = Path(td) / "tone.wav"
            samples = [int(8000 * math.sin(2 * math.pi * 440 * i / 8000)) for i in range(4000)]
            _write_wav(tone, samples)
            t_stats = analyze_wav(tone)
            self.assertTrue(t_stats["non_silent"])
            self.assertGreater(t_stats["peak_abs"], 7000)
            self.assertGreater(t_stats["active_windows"], 0)

    def test_frame_motion_and_concat_script(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            f1 = Path(td) / "f1.ppm"
            f2 = Path(td) / "f2.ppm"
            f1.write_bytes(b"frame-one")
            f2.write_bytes(b"frame-two")
            m = compute_frame_motion([f1, f1, f2])
            self.assertTrue(m["has_motion"])
            self.assertEqual(m["unique_frames"], 2)
            self.assertEqual(m["transitions"], 1)

            still = compute_frame_motion([f1, f1])
            self.assertFalse(still["has_motion"])

            script = build_concat_script(
                [{"t_s": 0.0, "path": str(f1)}, {"t_s": 1.25, "path": str(f2)}],
                end_time_s=2.0,
            )
            self.assertIn("ffconcat version 1.0", script)
            self.assertIn("duration 1.2500", script)
            self.assertIn("duration 0.7500", script)

    def test_safety_and_manifest_validation(self) -> None:
        for bad in ("/dev/sda1", "/boot/EFI", "/var/lib/sbctl", "/etc/nixos/configuration.nix"):
            with self.assertRaises(ValueError):
                check_safe_output_path(Path(bad))
        check_safe_output_path(Path("/tmp/showcase-safe-test"))

        good = {
            "schema": MANIFEST_SCHEMA,
            "scenes": [{"name": "boot_to_desktop"}],
            "video": {"has_motion": True},
            "audio": {"non_silent": True},
            "assets": {
                "mp4": {"sha256": "abc"},
                "webm": {"sha256": "def"},
                "poster": {"sha256": "123"},
            },
        }
        self.assertEqual(validate_manifest(good), [])
        bad_manifest = dict(good, audio={"non_silent": False})
        self.assertTrue(validate_manifest(bad_manifest))


if __name__ == "__main__":
    unittest.main()
