#!/usr/bin/env python3
"""Offline unit tests for elysian-console-bridge (DAB-732)."""

from __future__ import annotations

import base64
import unittest

import elysian_console_bridge as bridge


class TestElysianConsoleBridge(unittest.TestCase):
    def test_osc52_roundtrip_bel_and_st(self) -> None:
        text = "Elysian Realm\tconsole clipboard\nline 2"
        seq_bel = bridge.encode_osc52(text, selection="c", use_st=False)
        self.assertTrue(seq_bel.startswith("\x1b]52;c;") and seq_bel.endswith("\x07"))
        self.assertEqual(bridge.decode_osc52(seq_bel)["text"], text)

        seq_st = bridge.encode_osc52(text, selection="p", use_st=True)
        self.assertTrue(seq_st.startswith("\x1b]52;p;") and seq_st.endswith("\x1b\\"))
        dec = bridge.decode_osc52(seq_st)
        self.assertEqual(dec["selection"], "p")
        self.assertEqual(dec["text"], text)

    def test_osc52_rejects_control_injection_and_oversized(self) -> None:
        for bad in (
            "oops\x1b]52;c;abcd\x07",
            "bell\x07here",
            "del\x7fhere",
            "c0\x01byte",
            "c1\x85byte",
        ):
            with self.assertRaises(bridge.Osc52Error):
                bridge.encode_osc52(bad)
            raw_b64 = base64.b64encode(bad.encode("utf-8")).decode("ascii")
            with self.assertRaises(bridge.Osc52Error):
                bridge.decode_osc52(f"\x1b]52;c;{raw_b64}\x07")

        with self.assertRaises(bridge.Osc52Error):
            bridge.encode_osc52("x" * 65, max_bytes=64)
        huge_b64 = base64.b64encode(b"x" * 65).decode("ascii")
        with self.assertRaises(bridge.Osc52Error):
            bridge.decode_osc52(f"\x1b]52;c;{huge_b64}\x07", max_bytes=64)

        with self.assertRaises(bridge.Osc52Error):
            bridge.encode_osc52("ok", selection="x")
        with self.assertRaises(bridge.Osc52Error):
            bridge.decode_osc52("\x1b]52;c;!!!notbase64!!!\x07")
        with self.assertRaises(bridge.Osc52Error):
            bridge.decode_osc52("\x1b]52;c;////\x07")  # invalid UTF-8
        with self.assertRaises(bridge.Osc52Error):
            bridge.encode_osc52("ok", max_bytes=True)  # bool rejected

    def test_bridge_write_wayland_skip_and_forward(self) -> None:
        seq = bridge.encode_osc52("hello world", selection="p")
        skipped = bridge.bridge_write_wayland(seq, which=lambda _n: None, env={})
        self.assertEqual(skipped["status"], "skipped:no-wayland-clipboard")

        recorded: dict[str, object] = {}

        def fake_runner(cmd, *, input_bytes=None):
            recorded["cmd"] = list(cmd)
            recorded["input"] = input_bytes
            return 0, ""

        ok = bridge.bridge_write_wayland(
            seq,
            which=lambda n: "/usr/bin/wl-copy" if n == "wl-copy" else None,
            runner=fake_runner,
            env={"WAYLAND_DISPLAY": "wayland-0"},
        )
        self.assertEqual(ok["status"], "pass")
        self.assertEqual(recorded["cmd"], ["/usr/bin/wl-copy", "--primary"])
        self.assertEqual(recorded["input"], b"hello world")

    def test_status_bar_collect_format_and_self_test(self) -> None:
        def fake_runner(cmd, *, input_bytes=None):
            if cmd == ["zpool", "status", "-x"]:
                return 0, "all pools are healthy\n"
            if cmd[:4] == ["zfs", "list", "-H", "-t"]:
                return 0, "rpool/nixos/root@pre-stage4a\n"
            if cmd == ["ip", "-br", "addr"]:
                return 0, "lo UNKNOWN 127.0.0.1/8\nenp5s0 UP 192.0.2.10/24\n"
            return 1, ""

        status = bridge.collect_status_bar(
            env={"ELYSIAN_XKB_LAYOUT": "us"},
            runner=fake_runner,
            readlink=lambda _p: "/nix/store/abc123-nixos-system-cyrene",
        )
        self.assertTrue(status["read_only"])
        self.assertEqual(status["zfs"], "zfs:healthy")
        self.assertEqual(status["rollback_hint"], "snap:@pre-stage4a")
        self.assertEqual(status["network"], "net:enp5s0=192.0.2.10")
        self.assertEqual(status["keymap"], "kb:us")

        bar = bridge.format_status_bar(status, width=120, high_contrast=True)
        self.assertTrue(bar.startswith("[AAA] "))
        short = bridge.format_status_bar(status, width=20)
        self.assertEqual(len(short), 20)
        self.assertTrue(short.endswith("..."))

        self.assertEqual(bridge.run_self_test()["self_test"], "ok")


if __name__ == "__main__":
    unittest.main()
