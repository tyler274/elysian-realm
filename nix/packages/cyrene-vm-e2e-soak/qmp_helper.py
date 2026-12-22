#!/usr/bin/env python3
"""Minimal pure-stdlib Unix-socket QMP client for Elysia VM bring-up (`DAB-457`).

Provides bounded-timeout QMP handshake, status queries, `screendump` capture
with strict Netpbm P6 PPM header/payload validation and blank-frame detection,
`send-key`, `system_powerdown`, and `quit`. Usable as a Python module or CLI.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import struct
import sys
import time
from typing import Any
import zlib

DEFAULT_TIMEOUT_SEC = 10.0
DEFAULT_CONNECT_RETRIES = 20
DEFAULT_CONNECT_DELAY_SEC = 0.25
MAX_QMP_EVENTS_PER_CMD = 256
MAX_PPM_BYTES = 128 * 1024 * 1024  # 128 MiB cap to avoid unbounded reads.
INPUT_ABS_MAX = 32767
VALID_MOUSE_BUTTONS = frozenset(
    {"left", "middle", "right", "wheel-up", "wheel-down", "side", "extra"}
)

_PPM_HEADER_RE = re.compile(rb"^P6\n(\d+) (\d+)\n255\n")

# Printable ASCII -> (qcode, needs_shift) for QMP input-send-event typing.
_ASCII_QCODE_MAP: dict[str, tuple[str, bool]] = {
    " ": ("spc", False),
    "\t": ("tab", False),
    "\n": ("ret", False),
    "-": ("minus", False),
    "_": ("minus", True),
    "=": ("equal", False),
    "+": ("equal", True),
    "[": ("bracket_left", False),
    "{": ("bracket_left", True),
    "]": ("bracket_right", False),
    "}": ("bracket_right", True),
    "\\": ("backslash", False),
    "|": ("backslash", True),
    ";": ("semicolon", False),
    ":": ("semicolon", True),
    "'": ("apostrophe", False),
    '"': ("apostrophe", True),
    ",": ("comma", False),
    "<": ("comma", True),
    ".": ("dot", False),
    ">": ("dot", True),
    "/": ("slash", False),
    "?": ("slash", True),
    "`": ("grave_accent", False),
    "~": ("grave_accent", True),
    "!": ("1", True),
    "@": ("2", True),
    "#": ("3", True),
    "$": ("4", True),
    "%": ("5", True),
    "^": ("6", True),
    "&": ("7", True),
    "*": ("8", True),
    "(": ("9", True),
    ")": ("0", True),
}


class QmpError(RuntimeError):
    """Raised on QMP protocol errors, timeouts, or invalid frame captures."""


def _validate_safe_path(raw_path: str, label: str) -> str:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise QmpError(f"{label} must be a non-empty string")
    if "\x00" in raw_path or "\n" in raw_path or "\r" in raw_path:
        raise QmpError(f"{label} contains forbidden control character")
    return os.path.abspath(os.path.expanduser(raw_path))


def compute_file_sha256(path: str | Path) -> str:
    """Compute hex SHA-256 of a file using bounded 1 MiB streaming chunks."""
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def validate_ppm_file(path: str | Path) -> dict[str, Any]:
    """Validate a binary Netpbm P6 PPM screenshot and detect all-black frames."""
    p = Path(path)
    if not p.is_file():
        raise QmpError(f"PPM screenshot missing: {p}")
    size = p.stat().st_size
    if size <= 0 or size > MAX_PPM_BYTES:
        raise QmpError(f"PPM screenshot size out of bounds ({size} bytes): {p}")

    raw = p.read_bytes()
    match = _PPM_HEADER_RE.match(raw)
    if not match:
        raise QmpError(f"invalid Netpbm P6 header in {p}")
    width = int(match.group(1))
    height = int(match.group(2))
    if width <= 0 or height <= 0:
        raise QmpError(f"invalid PPM dimensions {width}x{height} in {p}")
    header_end = match.end()
    expected_len = header_end + width * height * 3
    if len(raw) != expected_len:
        raise QmpError(
            f"PPM payload length mismatch in {p}: got {len(raw)}, expected {expected_len}"
        )

    pixels = memoryview(raw)[header_end:]
    # Check whether the frame has any non-zero pixel byte (detects blank/black screen).
    non_blank = any(b != 0 for b in pixels)
    sha256 = hashlib.sha256(raw).hexdigest()
    return {
        "path": str(p),
        "format": "ppm",
        "width": width,
        "height": height,
        "bytes": len(raw),
        "sha256": sha256,
        "non_blank": non_blank,
    }


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def ppm_to_png(ppm_path: str | Path, png_path: str | Path) -> dict[str, Any]:
    """Convert a binary Netpbm P6 PPM screenshot to RGB PNG (pure stdlib `zlib`+`struct`)."""
    info = validate_ppm_file(ppm_path)
    raw = Path(ppm_path).read_bytes()
    match = _PPM_HEADER_RE.match(raw)
    assert match is not None
    width = int(match.group(1))
    height = int(match.group(2))
    rgb = memoryview(raw)[match.end() :]
    stride = width * 3
    scanlines = bytearray()
    for y in range(height):
        scanlines.append(0)  # Filter type 0 (None)
        scanlines.extend(rgb[y * stride : (y + 1) * stride])

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)  # 8-bit RGB
    idat = zlib.compress(bytes(scanlines), level=6)
    png_bytes = (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )
    out = Path(png_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(png_bytes)
    return {
        "path": str(out),
        "format": "png",
        "width": width,
        "height": height,
        "bytes": len(png_bytes),
        "sha256": hashlib.sha256(png_bytes).hexdigest(),
        "non_blank": info["non_blank"],
    }


class QmpClient:
    """Synchronous line-oriented QMP client over a Unix domain socket."""

    def __init__(
        self,
        socket_path: str,
        *,
        timeout_sec: float = DEFAULT_TIMEOUT_SEC,
        max_events: int = MAX_QMP_EVENTS_PER_CMD,
    ) -> None:
        self.socket_path = _validate_safe_path(socket_path, "socket_path")
        if timeout_sec <= 0:
            raise QmpError("timeout_sec must be positive")
        if max_events <= 0:
            raise QmpError("max_events must be positive")
        self.timeout_sec = float(timeout_sec)
        self.max_events = max_events
        self._sock: socket.socket | None = None
        self._buf = b""
        self.greeting: dict[str, Any] | None = None

    def connect(
        self,
        *,
        retries: int = DEFAULT_CONNECT_RETRIES,
        retry_delay_sec: float = DEFAULT_CONNECT_DELAY_SEC,
    ) -> dict[str, Any]:
        """Connect to the QMP socket, read greeting, and enable capabilities."""
        last_err: OSError | None = None
        for attempt in range(max(1, retries)):
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(self.timeout_sec)
            try:
                sock.connect(self.socket_path)
                self._sock = sock
                break
            except OSError as exc:
                sock.close()
                last_err = exc
                if attempt + 1 < retries:
                    time.sleep(retry_delay_sec)
        if self._sock is None:
            raise QmpError(
                f"failed to connect to QMP socket {self.socket_path}: {last_err}"
            )

        greeting = self._read_json_line()
        if not isinstance(greeting, dict) or "QMP" not in greeting:
            self.close()
            raise QmpError(f"unexpected QMP greeting: {greeting!r}")
        self.greeting = greeting
        self.execute("qmp_capabilities")
        return greeting

    def close(self) -> None:
        """Close the underlying socket cleanly."""
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None
                self._buf = b""

    def __enter__(self) -> QmpClient:
        self.connect()
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.close()

    def _read_json_line(self) -> dict[str, Any]:
        if self._sock is None:
            raise QmpError("QMP client is not connected")
        deadline = time.monotonic() + self.timeout_sec
        while True:
            nl = self._buf.find(b"\n")
            if nl >= 0:
                raw_line = self._buf[:nl]
                self._buf = self._buf[nl + 1 :]
                try:
                    obj = json.loads(raw_line.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise QmpError(f"malformed QMP JSON line: {exc}") from exc
                if not isinstance(obj, dict):
                    raise QmpError(f"QMP response is not a JSON object: {obj!r}")
                return obj

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise QmpError("timed out waiting for QMP response")
            self._sock.settimeout(remaining)
            try:
                chunk = self._sock.recv(4096)
            except OSError as exc:
                raise QmpError(f"QMP socket recv failed: {exc}") from exc
            if not chunk:
                raise QmpError("QMP peer closed connection")
            self._buf += chunk
            if len(self._buf) > 4 * 1024 * 1024:
                raise QmpError("QMP response line exceeded 4 MiB safety cap")

    def execute(
        self, command: str, arguments: dict[str, Any] | None = None
    ) -> Any:
        """Send one QMP command, skipping async events until return/error."""
        if self._sock is None:
            raise QmpError("QMP client is not connected")
        if not isinstance(command, str) or not command.strip():
            raise QmpError("QMP command name must be non-empty")
        payload: dict[str, Any] = {"execute": command}
        if arguments is not None:
            payload["arguments"] = arguments
        wire = (json.dumps(payload) + "\n").encode("utf-8")
        try:
            self._sock.sendall(wire)
        except OSError as exc:
            raise QmpError(f"QMP sendall failed for {command!r}: {exc}") from exc

        for _ in range(self.max_events):
            msg = self._read_json_line()
            if "return" in msg:
                return msg["return"]
            if "error" in msg:
                raise QmpError(f"QMP command {command!r} failed: {msg['error']}")
            if "event" in msg:
                continue
            raise QmpError(f"unexpected QMP message for {command!r}: {msg!r}")
        raise QmpError(
            f"exceeded {self.max_events} async events waiting for {command!r}"
        )

    def query_status(self) -> dict[str, Any]:
        """Query QEMU VM run state."""
        res = self.execute("query-status")
        if not isinstance(res, dict):
            raise QmpError(f"query-status returned non-object: {res!r}")
        return res

    def screendump(
        self,
        output_path: str,
        *,
        fmt: str = "ppm",
        validate_ppm: bool = True,
        device: str | None = None,
        head: int | None = None,
    ) -> dict[str, Any]:
        """Capture the guest framebuffer via QMP `screendump` (supports multi-head)."""
        if fmt not in ("ppm", "png"):
            raise QmpError(f"unsupported screendump format: {fmt!r}")
        if device is not None and (not isinstance(device, str) or not device.strip()):
            raise QmpError("screendump device must be a non-empty string")
        if head is not None and (isinstance(head, bool) or not isinstance(head, int) or head < 0):
            raise QmpError("screendump head must be a non-negative integer")
        abs_out = _validate_safe_path(output_path, "output_path")
        os.makedirs(os.path.dirname(abs_out) or ".", exist_ok=True)
        args: dict[str, Any] = {"filename": abs_out, "format": fmt}
        if device is not None:
            args["device"] = device.strip()
        if head is not None:
            args["head"] = head
        self.execute("screendump", args)
        if fmt == "ppm" and validate_ppm:
            return validate_ppm_file(abs_out)
        p = Path(abs_out)
        if not p.is_file() or p.stat().st_size == 0:
            raise QmpError(f"screendump did not produce non-empty file: {abs_out}")
        return {
            "path": abs_out,
            "format": fmt,
            "bytes": p.stat().st_size,
            "sha256": compute_file_sha256(abs_out),
        }

    def send_key(self, qcodes: list[str], *, hold_time_ms: int = 100) -> None:
        """Inject one or more QEMU qcode key presses into the guest."""
        if not qcodes or any(not isinstance(k, str) or not k for k in qcodes):
            raise QmpError("qcodes must be a non-empty list of strings")
        if isinstance(hold_time_ms, bool) or not (1 <= hold_time_ms <= 5000):
            raise QmpError("hold_time_ms must be an integer in [1, 5000]")
        self.execute(
            "send-key",
            {
                "keys": [{"type": "qcode", "data": k} for k in qcodes],
                "hold-time": hold_time_ms,
            },
        )

    def input_send_event(
        self,
        events: list[dict[str, Any]],
        *,
        device: str | None = None,
        head: int | None = None,
    ) -> None:
        """Send structured HID events via QMP `input-send-event`."""
        if not isinstance(events, list) or not events:
            raise QmpError("input-send-event events must be a non-empty list")
        if device is not None and (not isinstance(device, str) or not device.strip()):
            raise QmpError("input-send-event device must be a non-empty string")
        if head is not None and (isinstance(head, bool) or not isinstance(head, int) or head < 0):
            raise QmpError("input-send-event head must be a non-negative integer")
        args: dict[str, Any] = {"events": events}
        if device is not None:
            args["device"] = device.strip()
        if head is not None:
            args["head"] = head
        self.execute("input-send-event", args)

    @staticmethod
    def _scale_abs(coord: int, extent: int, label: str) -> int:
        if isinstance(extent, bool) or not isinstance(extent, int) or extent <= 1:
            raise QmpError(f"{label} extent must be an integer > 1")
        if isinstance(coord, bool) or not isinstance(coord, int) or coord < 0 or coord >= extent:
            raise QmpError(f"{label} coordinate {coord} out of bounds [0, {extent - 1}]")
        return round(coord * INPUT_ABS_MAX / (extent - 1))

    def move_abs(
        self,
        x: int,
        y: int,
        *,
        width: int = 1280,
        height: int = 800,
        device: str | None = None,
        head: int | None = None,
    ) -> None:
        """Move absolute pointer (`usb-tablet`) to pixel `(x, y)`."""
        ax = self._scale_abs(x, width, "x")
        ay = self._scale_abs(y, height, "y")
        self.input_send_event(
            [
                {"type": "abs", "data": {"axis": "x", "value": ax}},
                {"type": "abs", "data": {"axis": "y", "value": ay}},
            ],
            device=device,
            head=head,
        )

    def move_rel(
        self,
        dx: int,
        dy: int,
        *,
        device: str | None = None,
        head: int | None = None,
    ) -> None:
        """Move relative pointer (`usb-mouse`) by `(dx, dy)`."""
        if any(isinstance(v, bool) or not isinstance(v, int) for v in (dx, dy)):
            raise QmpError("move_rel dx and dy must be integers")
        self.input_send_event(
            [
                {"type": "rel", "data": {"axis": "x", "value": dx}},
                {"type": "rel", "data": {"axis": "y", "value": dy}},
            ],
            device=device,
            head=head,
        )

    def mouse_button(
        self,
        button: str,
        down: bool,
        *,
        device: str | None = None,
        head: int | None = None,
    ) -> None:
        """Press or release a pointer button via `input-send-event`."""
        if button not in VALID_MOUSE_BUTTONS:
            raise QmpError(f"unsupported mouse button: {button!r}")
        if not isinstance(down, bool):
            raise QmpError("mouse_button down must be a bool")
        self.input_send_event(
            [{"type": "btn", "data": {"down": down, "button": button}}],
            device=device,
            head=head,
        )

    def click(
        self,
        button: str = "left",
        *,
        x: int | None = None,
        y: int | None = None,
        width: int = 1280,
        height: int = 800,
        hold_time_ms: int = 50,
        device: str | None = None,
        head: int | None = None,
    ) -> None:
        """Click a mouse button (optionally moving `usb-tablet` to `(x, y)` first)."""
        if (x is None) != (y is None):
            raise QmpError("click x and y must both be provided or both omitted")
        if isinstance(hold_time_ms, bool) or not (1 <= hold_time_ms <= 5000):
            raise QmpError("hold_time_ms must be an integer in [1, 5000]")
        if x is not None and y is not None:
            self.move_abs(x, y, width=width, height=height, device=device, head=head)
        self.mouse_button(button, True, device=device, head=head)
        time.sleep(hold_time_ms / 1000.0)
        self.mouse_button(button, False, device=device, head=head)

    def double_click(
        self,
        button: str = "left",
        *,
        x: int | None = None,
        y: int | None = None,
        width: int = 1280,
        height: int = 800,
        hold_time_ms: int = 40,
        interval_ms: int = 80,
        device: str | None = None,
        head: int | None = None,
    ) -> None:
        """Perform a double-click via `input-send-event`."""
        self.click(
            button,
            x=x,
            y=y,
            width=width,
            height=height,
            hold_time_ms=hold_time_ms,
            device=device,
            head=head,
        )
        time.sleep(max(1, interval_ms) / 1000.0)
        self.click(button, hold_time_ms=hold_time_ms, device=device, head=head)

    def drag(
        self,
        x0: int,
        y0: int,
        x1: int,
        y1: int,
        *,
        button: str = "left",
        width: int = 1280,
        height: int = 800,
        steps: int = 8,
        step_delay_ms: int = 20,
        device: str | None = None,
        head: int | None = None,
    ) -> None:
        """Drag pointer smoothly from `(x0, y0)` to `(x1, y1)`."""
        if isinstance(steps, bool) or not isinstance(steps, int) or steps < 1:
            raise QmpError("drag steps must be an integer >= 1")
        self.move_abs(x0, y0, width=width, height=height, device=device, head=head)
        self.mouse_button(button, True, device=device, head=head)
        for i in range(1, steps + 1):
            nx = round(x0 + (x1 - x0) * (i / steps))
            ny = round(y0 + (y1 - y0) * (i / steps))
            self.move_abs(nx, ny, width=width, height=height, device=device, head=head)
            if step_delay_ms > 0:
                time.sleep(step_delay_ms / 1000.0)
        self.mouse_button(button, False, device=device, head=head)

    def scroll(
        self,
        delta: int,
        *,
        x: int | None = None,
        y: int | None = None,
        width: int = 1280,
        height: int = 800,
        step_delay_ms: int = 30,
        device: str | None = None,
        head: int | None = None,
    ) -> None:
        """Scroll wheel (`delta > 0` scrolls up, `delta < 0` scrolls down)."""
        if isinstance(delta, bool) or not isinstance(delta, int) or delta == 0:
            raise QmpError("scroll delta must be a non-zero integer")
        if (x is None) != (y is None):
            raise QmpError("scroll x and y must both be provided or both omitted")
        if x is not None and y is not None:
            self.move_abs(x, y, width=width, height=height, device=device, head=head)
        button = "wheel-up" if delta > 0 else "wheel-down"
        for _ in range(abs(delta)):
            self.mouse_button(button, True, device=device, head=head)
            self.mouse_button(button, False, device=device, head=head)
            if step_delay_ms > 0:
                time.sleep(step_delay_ms / 1000.0)

    def key_combo(
        self,
        qcodes: list[str],
        *,
        hold_time_ms: int = 50,
        device: str | None = None,
        head: int | None = None,
    ) -> None:
        """Press keys in order and release in reverse order via `input-send-event`."""
        if not qcodes or any(not isinstance(k, str) or not k for k in qcodes):
            raise QmpError("key_combo qcodes must be a non-empty list of strings")
        if isinstance(hold_time_ms, bool) or not (1 <= hold_time_ms <= 5000):
            raise QmpError("hold_time_ms must be an integer in [1, 5000]")
        for k in qcodes:
            self.input_send_event(
                [{"type": "key", "data": {"down": True, "key": {"type": "qcode", "data": k}}}],
                device=device,
                head=head,
            )
        time.sleep(hold_time_ms / 1000.0)
        for k in reversed(qcodes):
            self.input_send_event(
                [{"type": "key", "data": {"down": False, "key": {"type": "qcode", "data": k}}}],
                device=device,
                head=head,
            )

    def type_text(
        self,
        text: str,
        *,
        press_enter: bool = False,
        hold_time_ms: int = 20,
        delay_ms: int = 25,
        device: str | None = None,
        head: int | None = None,
    ) -> None:
        """Type printable ASCII text via `input-send-event` key events."""
        if not isinstance(text, str):
            raise QmpError("type_text input must be a string")
        for ch in text:
            if ch.islower() or ch.isdigit():
                qcode, shift = ch, False
            elif ch.isupper():
                qcode, shift = ch.lower(), True
            elif ch in _ASCII_QCODE_MAP:
                qcode, shift = _ASCII_QCODE_MAP[ch]
            else:
                raise QmpError(f"unsupported character for QMP type_text: {ch!r}")
            combo = ["shift", qcode] if shift else [qcode]
            self.key_combo(combo, hold_time_ms=hold_time_ms, device=device, head=head)
            if delay_ms > 0:
                time.sleep(delay_ms / 1000.0)
        if press_enter:
            self.key_combo(["ret"], hold_time_ms=hold_time_ms, device=device, head=head)

    def system_powerdown(self) -> None:
        """Send ACPI power button event for graceful guest shutdown."""
        self.execute("system_powerdown")

    def quit(self) -> None:
        """Terminate the QEMU process cleanly."""
        self.execute("quit")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qmp-sock", required=True, help="Path to QEMU QMP Unix socket")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_SEC)
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status", help="Query QEMU run status")

    p_shot = sub.add_parser("screendump", help="Capture framebuffer via QMP screendump")
    p_shot.add_argument("--out", required=True, help="Output PPM/PNG path")
    p_shot.add_argument("--format", default="ppm", choices=("ppm", "png"))

    p_key = sub.add_parser("send-key", help="Send qcode key combination")
    p_key.add_argument("keys", nargs="+")
    p_key.add_argument("--hold-ms", type=int, default=100)

    p_abs = sub.add_parser("move-abs", help="Move absolute pointer via input-send-event")
    p_abs.add_argument("--x", type=int, required=True)
    p_abs.add_argument("--y", type=int, required=True)
    p_abs.add_argument("--width", type=int, default=1280)
    p_abs.add_argument("--height", type=int, default=800)

    p_clk = sub.add_parser("click", help="Click mouse button via input-send-event")
    p_clk.add_argument("--button", default="left", choices=sorted(VALID_MOUSE_BUTTONS))
    p_clk.add_argument("--x", type=int)
    p_clk.add_argument("--y", type=int)
    p_clk.add_argument("--width", type=int, default=1280)
    p_clk.add_argument("--height", type=int, default=800)

    p_combo = sub.add_parser("key-combo", help="Send key combo via input-send-event")
    p_combo.add_argument("keys", nargs="+")
    p_combo.add_argument("--hold-ms", type=int, default=50)

    p_conv = sub.add_parser("ppm-to-png", help="Convert binary P6 PPM to PNG (pure stdlib)")
    p_conv.add_argument("--in", dest="inp", required=True, help="Input PPM path")
    p_conv.add_argument("--out", required=True, help="Output PNG path")

    sub.add_parser("powerdown", help="Send ACPI system_powerdown")
    sub.add_parser("quit", help="Send QMP quit")

    args = parser.parse_args(argv)
    if args.cmd == "ppm-to-png":
        try:
            print(json.dumps(ppm_to_png(args.inp, args.out), indent=2))
            return 0
        except QmpError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2), file=sys.stderr)
            return 1

    try:
        with QmpClient(args.qmp_sock, timeout_sec=args.timeout) as client:
            if args.cmd == "status":
                out: Any = client.query_status()
            elif args.cmd == "screendump":
                out = client.screendump(args.out, fmt=args.format)
            elif args.cmd == "send-key":
                client.send_key(args.keys, hold_time_ms=args.hold_ms)
                out = {"ok": True, "keys": args.keys}
            elif args.cmd == "move-abs":
                client.move_abs(args.x, args.y, width=args.width, height=args.height)
                out = {"ok": True, "x": args.x, "y": args.y}
            elif args.cmd == "click":
                client.click(args.button, x=args.x, y=args.y, width=args.width, height=args.height)
                out = {"ok": True, "button": args.button, "x": args.x, "y": args.y}
            elif args.cmd == "key-combo":
                client.key_combo(args.keys, hold_time_ms=args.hold_ms)
                out = {"ok": True, "keys": args.keys}
            elif args.cmd == "powerdown":
                client.system_powerdown()
                out = {"ok": True, "action": "system_powerdown"}
            else:
                client.quit()
                out = {"ok": True, "action": "quit"}
    except QmpError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2), file=sys.stderr)
        return 1

    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
