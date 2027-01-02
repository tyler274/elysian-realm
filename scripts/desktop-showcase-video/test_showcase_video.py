#!/usr/bin/env python3
"""Unit tests for desktop showcase video helpers and safety guards."""

from __future__ import annotations

import io
import json
import math
from contextlib import redirect_stdout
from pathlib import Path
import struct
import sys
import tempfile
import unittest
import wave

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import capture  # noqa: E402
from encode_and_verify import encode_animated_webp  # noqa: E402
from media_utils import (  # noqa: E402
    MANIFEST_SCHEMA,
    MANIFEST_SCHEMA_V2,
    MAX_WEBP_BYTES,
    READINESS_SCHEMA,
    SHOWCASE_SCENES_V2,
    WEBP_PRESETS,
    YOUTUBE_SHOWCASE_URL,
    analyze_wav,
    build_concat_script,
    build_readiness_gap_report,
    build_webp_ffmpeg_argv,
    check_safe_output_path,
    check_webp_size_budget,
    compute_frame_motion,
    select_webp_preset,
    validate_manifest,
    validate_manifest_v2,
    validate_showcase_url,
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

    def test_youtube_5scene_plan_and_url_validation(self) -> None:
        self.assertEqual(len(SHOWCASE_SCENES_V2), 5)
        self.assertEqual(YOUTUBE_SHOWCASE_URL, "https://www.youtube.com/watch?v=RUe2BDz6RO4")
        self.assertEqual(validate_showcase_url(YOUTUBE_SHOWCASE_URL), YOUTUBE_SHOWCASE_URL)
        for bad in (
            "http://www.youtube.com/watch?v=RUe2BDz6RO4",
            "https://user:pass@www.youtube.com/watch?v=RUe2BDz6RO4",
            "https://www.youtube.com/watch?v=RUe2BDz6RO4;id",
            "https://www.youtube.com/watch?v=bad space",
            "",
        ):
            with self.assertRaises(ValueError):
                validate_showcase_url(bad)

        plan = capture.build_youtube_5scene_plan(YOUTUBE_SHOWCASE_URL)
        self.assertEqual([s["name"] for s in plan], [name for name, _ in SHOWCASE_SCENES_V2])
        self.assertEqual(plan[-1]["url"], YOUTUBE_SHOWCASE_URL)

    def test_webp_argv_presets_and_size_budget(self) -> None:
        p0 = select_webp_preset(0)
        p_last = select_webp_preset(len(WEBP_PRESETS) - 1)
        self.assertGreater(p0["width"], p_last["width"])
        self.assertGreater(p0["fps"], p_last["fps"])
        self.assertGreater(p0["quality"], p_last["quality"])
        with self.assertRaises(ValueError):
            select_webp_preset(-1)
        with self.assertRaises(IndexError):
            select_webp_preset(len(WEBP_PRESETS))

        argv = build_webp_ffmpeg_argv(
            "ffmpeg",
            Path("/tmp/concat.txt"),
            Path("/tmp/out.webp"),
            width=p0["width"],
            height=p0["height"],
            fps=p0["fps"],
            quality=p0["quality"],
            target_dur="12.000",
        )
        self.assertIn("libwebp", argv)
        self.assertIn("-loop", argv)
        self.assertEqual(argv[-1], "/tmp/out.webp")

        with tempfile.TemporaryDirectory() as td:
            good_webp = Path(td) / "good.webp"
            good_webp.write_bytes(b"RIFF\x20\x00\x00\x00WEBP" + b"\x00" * 32)
            b_ok = check_webp_size_budget(good_webp, max_bytes=MAX_WEBP_BYTES)
            self.assertTrue(b_ok["is_webp"])
            self.assertTrue(b_ok["within_budget"])

            over_webp = Path(td) / "over.webp"
            over_webp.write_bytes(b"RIFF\x20\x00\x00\x00WEBP" + b"\x00" * 100)
            b_over = check_webp_size_budget(over_webp, max_bytes=64)
            self.assertTrue(b_over["is_webp"])
            self.assertFalse(b_over["within_budget"])

            fake_webp = Path(td) / "fake.webp"
            fake_webp.write_bytes(b"NOT_A_WEBP_FILE!")
            b_fake = check_webp_size_budget(fake_webp)
            self.assertFalse(b_fake["is_webp"])
            self.assertFalse(b_fake["within_budget"])

    def test_encode_animated_webp_retries_presets_to_fit_budget(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            concat = Path(td) / "concat.txt"
            concat.write_text("ffconcat version 1.0\n", encoding="utf-8")
            out = Path(td) / "showcase.webp"
            calls = {"n": 0}

            def fake_run(argv: list[str], check: bool = True) -> None:
                calls["n"] += 1
                payload = b"\x00" * (200 if calls["n"] == 1 else 40)
                out.write_bytes(b"RIFF\x20\x00\x00\x00WEBP" + payload)

            meta = encode_animated_webp("ffmpeg", concat, out, "5.000", max_bytes=128, runner=fake_run)
            self.assertEqual(calls["n"], 2)
            self.assertTrue(meta["within_budget"])
            self.assertEqual(meta["preset_attempt"], 1)

            def always_too_big(argv: list[str], check: bool = True) -> None:
                out.write_bytes(b"RIFF\x20\x00\x00\x00WEBP" + b"\x00" * 512)

            with self.assertRaises(RuntimeError):
                encode_animated_webp("ffmpeg", concat, out, "5.000", max_bytes=128, runner=always_too_big)

    def test_readiness_report_and_manifest_v2_validation(self) -> None:
        pending = build_readiness_gap_report()
        self.assertEqual(pending["schema"], READINESS_SCHEMA)
        self.assertEqual(pending["overall_status"], "Partial")
        self.assertEqual(pending["summary"]["ready"], 0)

        blocked = build_readiness_gap_report(
            {"kvm_device": {"status": "Missing", "detail": "/dev/kvm absent"}}
        )
        self.assertEqual(blocked["overall_status"], "Blocked")
        self.assertEqual(blocked["summary"]["missing"], 1)

        all_ready = build_readiness_gap_report(
            {cid: {"status": "Ready", "detail": "ok"} for cid in (
                "philia_artwork",
                "zfs_elysia_kernel",
                "elysian_greeter_vulkan",
                "elysian_kwin_wayland",
                "pipewire_audio",
                "xdg_portals",
                "firefox_youtube",
                "libwebp_encoder",
                "ffmpeg_ffprobe",
                "kvm_device",
            )}
        )
        self.assertEqual(all_ready["overall_status"], "Ready")

        v2 = {
            "schema": MANIFEST_SCHEMA_V2,
            "scenes": [{"name": name, "title": title} for name, title in SHOWCASE_SCENES_V2],
            "video": {"has_motion": True},
            "audio": {"non_silent": True},
            "assets": {
                "mp4": {"sha256": "aaa"},
                "webm": {"sha256": "bbb"},
                "webp": {"sha256": "ccc", "bytes": 1024, "within_budget": True},
                "poster": {"sha256": "ddd"},
            },
            "readiness_gaps": pending,
        }
        self.assertEqual(validate_manifest_v2(v2), [])

        v2_over = dict(v2, assets=dict(v2["assets"], webp={"sha256": "ccc", "bytes": MAX_WEBP_BYTES, "within_budget": True}))
        self.assertTrue(validate_manifest_v2(v2_over))

    def test_capture_dry_run_and_net_toggle(self) -> None:
        buf = io.StringIO()
        with tempfile.TemporaryDirectory() as td:
            r_out = Path(td) / "readiness.json"
            with redirect_stdout(buf):
                rc = capture.main(["--dry-run", "--readiness-out", str(r_out)])
            self.assertEqual(rc, 0)
            self.assertTrue(r_out.is_file())
        plan = capture.json.loads(buf.getvalue())
        self.assertEqual(plan["schema"], "elysian-showcase-plan/v2")
        self.assertEqual(len(plan["scenes"]), 5)

        argv_net = capture.build_showcase_qemu_argv(
            ovmf_code=Path("/k/code"),
            ovmf_vars=Path("/k/vars"),
            tpm_sock=Path("/t/sock"),
            qmp_sock=Path("/q/sock"),
            qmp_rec_sock=Path("/qr/sock"),
            esp_img=Path("/e/esp.img"),
            rpool_qcow2=Path("/r/r.qcow2"),
            elysia_combined=Path("/el/e.img"),
            bundle_squashfs=Path("/b/b.sqfs"),
            audio_wav=Path("/a/a.wav"),
            enable_net=True,
        )
        self.assertIn("virtio-net-pci,netdev=net0", argv_net)
        argv_nonet = capture.build_showcase_qemu_argv(
            ovmf_code=Path("/k/code"),
            ovmf_vars=Path("/k/vars"),
            tpm_sock=Path("/t/sock"),
            qmp_sock=Path("/q/sock"),
            qmp_rec_sock=Path("/qr/sock"),
            esp_img=Path("/e/esp.img"),
            rpool_qcow2=Path("/r/r.qcow2"),
            elysia_combined=Path("/el/e.img"),
            bundle_squashfs=Path("/b/b.sqfs"),
            audio_wav=Path("/a/a.wav"),
            enable_net=False,
        )
        self.assertNotIn("virtio-net-pci,netdev=net0", argv_nonet)


if __name__ == "__main__":
    unittest.main()
