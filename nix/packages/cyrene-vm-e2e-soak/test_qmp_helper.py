#!/usr/bin/env python3
"""Unit tests for `qmp_helper.py` using an in-process fake Unix-socket QMP server."""

from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import struct
import tempfile
import threading
import unittest
import zlib

from qmp_helper import QmpClient, QmpError, compute_file_sha256, ppm_to_png, validate_ppm_file


class _FakeQmpServer:
    def __init__(self, sock_path: str, handler=None) -> None:
        self.sock_path = sock_path
        self.handler = handler
        self.commands: list[dict] = []
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(sock_path)
        self._srv.listen(1)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._stop = False

    def start(self) -> None:
        self._thread.start()

    def close(self) -> None:
        self._stop = True
        try:
            self._srv.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)

    def _serve(self) -> None:
        try:
            conn, _ = self._srv.accept()
        except OSError:
            return
        with conn:
            conn.sendall(b'{"QMP": {"version": {"qemu": {"major": 11}}, "capabilities": []}}\n')
            buf = b""
            while not self._stop:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    cmd = json.loads(line.decode("utf-8"))
                    self.commands.append(cmd)
                    name = cmd.get("execute")
                    if self.handler is not None:
                        replies = self.handler(cmd)
                    elif name == "qmp_capabilities":
                        replies = [{"return": {}}]
                    elif name == "query-status":
                        replies = [
                            {"event": "RTC_CHANGE", "data": {"offset": 0}},
                            {"return": {"running": True, "status": "running"}},
                        ]
                    elif name == "screendump":
                        out = Path(cmd["arguments"]["filename"])
                        # Emit a valid 2x2 non-blank P6 PPM.
                        out.write_bytes(b"P6\n2 2\n255\n" + b"\xff\x00\x80" * 4)
                        replies = [{"return": {}}]
                    else:
                        replies = [{"return": {}}]
                    for rep in replies:
                        conn.sendall((json.dumps(rep) + "\n").encode("utf-8"))


class QmpHelperTests(unittest.TestCase):
    def test_handshake_status_skips_events_and_screendump_validates_ppm(self) -> None:
        with tempfile.TemporaryDirectory(prefix="qmp-test-") as tmp:
            sock_path = os.path.join(tmp, "qmp.sock")
            shot_path = os.path.join(tmp, "screen.ppm")
            srv = _FakeQmpServer(sock_path)
            srv.start()
            try:
                with QmpClient(sock_path, timeout_sec=3.0) as client:
                    status = client.query_status()
                    self.assertTrue(status["running"])
                    info = client.screendump(shot_path)
                    self.assertEqual(info["width"], 2)
                    self.assertEqual(info["height"], 2)
                    self.assertTrue(info["non_blank"])
                    self.assertEqual(info["sha256"], compute_file_sha256(shot_path))
                    client.send_key(["ret"], hold_time_ms=50)
                    client.system_powerdown()
                    client.quit()
            finally:
                srv.close()

            cmd_names = [c["execute"] for c in srv.commands]
            self.assertEqual(
                cmd_names,
                [
                    "qmp_capabilities",
                    "query-status",
                    "screendump",
                    "send-key",
                    "system_powerdown",
                    "quit",
                ],
            )

    def test_blank_ppm_and_bad_header_detected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="qmp-ppm-") as tmp:
            blank = Path(tmp) / "blank.ppm"
            blank.write_bytes(b"P6\n2 2\n255\n" + b"\x00" * 12)
            info = validate_ppm_file(blank)
            self.assertFalse(info["non_blank"])

            trunc = Path(tmp) / "trunc.ppm"
            trunc.write_bytes(b"P6\n2 2\n255\n\x01\x02")
            with self.assertRaises(QmpError):
                validate_ppm_file(trunc)

            bad = Path(tmp) / "bad.ppm"
            bad.write_bytes(b"P3\n2 2\n255\n")
            with self.assertRaises(QmpError):
                validate_ppm_file(bad)

    def test_qmp_error_and_event_flood_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="qmp-err-") as tmp:
            sock_path = os.path.join(tmp, "qmp.sock")

            def handler(cmd: dict) -> list[dict]:
                if cmd["execute"] == "qmp_capabilities":
                    return [{"return": {}}]
                if cmd["execute"] == "query-status":
                    return [{"event": "SPAM"} for _ in range(5)]
                return [{"error": {"class": "GenericError", "desc": "boom"}}]

            srv = _FakeQmpServer(sock_path, handler=handler)
            srv.start()
            try:
                with QmpClient(sock_path, timeout_sec=2.0, max_events=3) as client:
                    with self.assertRaises(QmpError):
                        client.query_status()
                    with self.assertRaises(QmpError):
                        client.quit()
            finally:
                srv.close()

    def test_ppm_to_png_roundtrip_pure_stdlib(self) -> None:
        with tempfile.TemporaryDirectory(prefix="qmp-png-") as tmp:
            ppm = Path(tmp) / "shot.ppm"
            png = Path(tmp) / "shot.png"
            rgb = b"\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc"
            ppm.write_bytes(b"P6\n2 2\n255\n" + rgb)
            info = ppm_to_png(ppm, png)
            self.assertEqual(info["format"], "png")
            self.assertEqual((info["width"], info["height"]), (2, 2))
            self.assertTrue(info["non_blank"])
            raw = png.read_bytes()
            self.assertTrue(raw.startswith(b"\x89PNG\r\n\x1a\n"))
            # Parse chunks and verify IDAT inflates to exact filter-0 RGB scanlines.
            pos = 8
            chunks: dict[bytes, bytes] = {}
            while pos < len(raw):
                length = struct.unpack(">I", raw[pos : pos + 4])[0]
                ctype = raw[pos + 4 : pos + 8]
                cdata = raw[pos + 8 : pos + 8 + length]
                crc_got = struct.unpack(">I", raw[pos + 8 + length : pos + 12 + length])[0]
                self.assertEqual(crc_got, zlib.crc32(ctype + cdata) & 0xFFFFFFFF)
                chunks[ctype] = cdata
                pos += 12 + length
            self.assertEqual(set(chunks.keys()), {b"IHDR", b"IDAT", b"IEND"})
            w, h, bit_depth, color_type = struct.unpack(">IIBB", chunks[b"IHDR"][:10])
            self.assertEqual((w, h, bit_depth, color_type), (2, 2, 8, 2))
            expected_scanlines = b"\x00" + rgb[:6] + b"\x00" + rgb[6:]
            self.assertEqual(zlib.decompress(chunks[b"IDAT"]), expected_scanlines)

    def test_screendump_device_head_args_and_validation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="qmp-mh-") as tmp:
            sock_path = os.path.join(tmp, "qmp.sock")
            ppm = os.path.join(tmp, "head1.ppm")

            def handler(cmd: dict) -> list[dict]:
                if cmd["execute"] == "screendump":
                    Path(cmd["arguments"]["filename"]).write_bytes(b"P6\n2 2\n255\n" + b"\x22" * 12)
                return [{"return": {}}]

            srv = _FakeQmpServer(sock_path, handler=handler)
            srv.start()
            try:
                with QmpClient(sock_path, timeout_sec=2.0) as client:
                    info = client.screendump(ppm, device="gpu0", head=1)
                    self.assertTrue(info["non_blank"])
                    with self.assertRaises(QmpError):
                        client.screendump(ppm, head=-1)
                    with self.assertRaises(QmpError):
                        client.screendump(ppm, head=True)  # type: ignore[arg-type]
                    with self.assertRaises(QmpError):
                        client.screendump(ppm, device="  ")
            finally:
                srv.close()

            sd = [c for c in srv.commands if c["execute"] == "screendump"][0]
            self.assertEqual(sd["arguments"]["device"], "gpu0")
            self.assertEqual(sd["arguments"]["head"], 1)

    def test_input_send_event_hid_methods_and_validation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="qmp-hid-") as tmp:
            sock_path = os.path.join(tmp, "qmp.sock")
            srv = _FakeQmpServer(sock_path)
            srv.start()
            try:
                with QmpClient(sock_path, timeout_sec=2.0) as client:
                    client.move_abs(639, 399, width=1280, height=800)
                    client.move_rel(12, -7)
                    client.click("left", x=100, y=200, hold_time_ms=1)
                    client.double_click("left", hold_time_ms=1, interval_ms=1)
                    client.drag(10, 20, 30, 40, steps=2, step_delay_ms=0)
                    client.scroll(2, step_delay_ms=0)
                    client.scroll(-1, step_delay_ms=0)
                    client.key_combo(["ctrl", "shift", "c"], hold_time_ms=1)
                    client.type_text("Hi!", hold_time_ms=1, delay_ms=0)

                    with self.assertRaises(QmpError):
                        client.input_send_event([])
                    with self.assertRaises(QmpError):
                        client.move_abs(1280, 0, width=1280, height=800)
                    with self.assertRaises(QmpError):
                        client.move_abs(0, -1, width=1280, height=800)
                    with self.assertRaises(QmpError):
                        client.mouse_button("bogus", True)
                    with self.assertRaises(QmpError):
                        client.scroll(0)
                    with self.assertRaises(QmpError):
                        client.key_combo([])
                    with self.assertRaises(QmpError):
                        client.click(x=10)
            finally:
                srv.close()

            ise = [c for c in srv.commands if c["execute"] == "input-send-event"]
            self.assertGreater(len(ise), 20)
            # First event moves abs pointer near center.
            first_ev = ise[0]["arguments"]["events"]
            self.assertEqual(first_ev[0]["type"], "abs")
            self.assertEqual(first_ev[0]["data"]["axis"], "x")
            self.assertEqual(first_ev[1]["data"]["axis"], "y")
            self.assertAlmostEqual(first_ev[0]["data"]["value"], 16371, delta=5)
            # Confirm rel movement emitted.
            rel_evs = [c["arguments"]["events"] for c in ise if c["arguments"]["events"][0]["type"] == "rel"]
            self.assertEqual(rel_evs[0][0]["data"]["value"], 12)
            self.assertEqual(rel_evs[0][1]["data"]["value"], -7)
            # Confirm key_combo presses ctrl->shift->c then releases c->shift->ctrl.
            key_seq = [
                (c["arguments"]["events"][0]["data"]["key"]["data"], c["arguments"]["events"][0]["data"]["down"])
                for c in ise
                if c["arguments"]["events"][0]["type"] == "key"
            ]
            self.assertEqual(
                key_seq[:6],
                [
                    ("ctrl", True),
                    ("shift", True),
                    ("c", True),
                    ("c", False),
                    ("shift", False),
                    ("ctrl", False),
                ],
            )
            # Confirm wheel-up and wheel-down pulses.
            btns = [
                (c["arguments"]["events"][0]["data"]["button"], c["arguments"]["events"][0]["data"]["down"])
                for c in ise
                if c["arguments"]["events"][0]["type"] == "btn"
            ]
            self.assertIn(("wheel-up", True), btns)
            self.assertIn(("wheel-down", True), btns)

    def test_invalid_inputs_rejected(self) -> None:
        with self.assertRaises(QmpError):
            QmpClient("")
        with self.assertRaises(QmpError):
            QmpClient("/tmp/bad\x00.sock")


if __name__ == "__main__":
    unittest.main()
