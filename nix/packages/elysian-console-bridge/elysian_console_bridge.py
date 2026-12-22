#!/usr/bin/env python3
"""Sanitized OSC 52 <-> Wayland/SDDM clipboard bridge and console status-bar helper.

Implements strict bounds and control-byte sanitization for OSC 52 terminal
clipboard sequences alongside a read-only live status bar summarizing ZFS pool
health, active NixOS generation and latest rollback snapshot hint, network IP,
and keyboard layout. Pure Python 3 standard library.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any, Callable, Mapping, Sequence

SCHEMA_VERSION = "elysian-console-bridge/v1"
DEFAULT_MAX_OSC52_BYTES = 65536
HARD_MAX_OSC52_BYTES = 1048576
ALLOWED_SELECTIONS = frozenset({"c", "p", "s", "0", "1", "2", "3", "4", "5", "6", "7"})
OSC52_RE = re.compile(r"^\x1b\]52;([cps0-7]{0,8});([A-Za-z0-9+/=]*)(?:\x07|\x1b\\)$")
ALLOWED_CONTROL_CHARS = frozenset({"\n", "\r", "\t"})


class Osc52Error(ValueError):
    """Raised when an OSC 52 clipboard sequence violates safety or syntax rules."""


def _validate_max_bytes(max_bytes: int) -> int:
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int):
        raise Osc52Error("max_bytes must be an integer")
    if max_bytes <= 0 or max_bytes > HARD_MAX_OSC52_BYTES:
        raise Osc52Error(f"max_bytes must be in 1..={HARD_MAX_OSC52_BYTES}")
    return max_bytes


def _validate_selection(selection: str) -> str:
    if not isinstance(selection, str):
        raise Osc52Error("selection must be a string")
    if len(selection) > 8:
        raise Osc52Error("selection too long")
    for ch in selection:
        if ch not in ALLOWED_SELECTIONS:
            raise Osc52Error(f"invalid OSC 52 selection target: {ch!r}")
    return selection or "c"


def sanitize_clipboard_text(text: str, *, max_bytes: int = DEFAULT_MAX_OSC52_BYTES) -> str:
    """Validate UTF-8 byte length and strip unsafe C0/DEL/ESC control bytes."""
    cap = _validate_max_bytes(max_bytes)
    if not isinstance(text, str):
        raise Osc52Error("clipboard text must be a string")
    encoded = text.encode("utf-8")
    if len(encoded) > cap:
        raise Osc52Error(f"clipboard payload exceeds limit ({len(encoded)} > {cap} bytes)")
    for ch in text:
        code = ord(ch)
        if code == 0x1B or code == 0x7F or (code < 0x20 and ch not in ALLOWED_CONTROL_CHARS):
            raise Osc52Error(f"forbidden control byte U+{code:04X} in clipboard payload")
        if 0x80 <= code <= 0x9F:
            raise Osc52Error(f"forbidden C1 control byte U+{code:04X} in clipboard payload")
    return text


def encode_osc52(
    text: str,
    *,
    selection: str = "c",
    max_bytes: int = DEFAULT_MAX_OSC52_BYTES,
    use_st: bool = False,
) -> str:
    """Encode sanitized UTF-8 clipboard text into a bounded OSC 52 escape sequence."""
    sel = _validate_selection(selection)
    clean = sanitize_clipboard_text(text, max_bytes=max_bytes)
    b64 = base64.b64encode(clean.encode("utf-8")).decode("ascii")
    terminator = "\x1b\\" if use_st else "\x07"
    return f"\x1b]52;{sel};{b64}{terminator}"


def decode_osc52(
    seq: str,
    *,
    max_bytes: int = DEFAULT_MAX_OSC52_BYTES,
) -> dict[str, Any]:
    """Strictly parse, bound, decode, and sanitize an OSC 52 escape sequence."""
    cap = _validate_max_bytes(max_bytes)
    if not isinstance(seq, str):
        raise Osc52Error("OSC 52 sequence must be a string")
    max_b64_len = ((cap + 2) // 3) * 4
    # Reject oversized frames before invoking base64 decode.
    if len(seq) > max_b64_len + 32:
        raise Osc52Error("OSC 52 sequence exceeds bounded frame length")
    match = OSC52_RE.match(seq)
    if match is None:
        raise Osc52Error("malformed OSC 52 sequence")
    sel = _validate_selection(match.group(1) or "c")
    payload_b64 = match.group(2)
    if len(payload_b64) > max_b64_len:
        raise Osc52Error("base64 payload exceeds max_bytes limit")
    if payload_b64 == "":
        return {"selection": sel, "text": "", "byte_len": 0, "is_query": False}
    try:
        raw = base64.b64decode(payload_b64.encode("ascii"), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise Osc52Error(f"invalid base64 payload: {exc}") from exc
    if len(raw) > cap:
        raise Osc52Error(f"decoded payload exceeds limit ({len(raw)} > {cap} bytes)")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise Osc52Error(f"invalid UTF-8 payload: {exc}") from exc
    clean = sanitize_clipboard_text(text, max_bytes=cap)
    return {"selection": sel, "text": clean, "byte_len": len(raw), "is_query": False}


def _default_runner(cmd: Sequence[str], *, input_bytes: bytes | None = None) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            list(cmd),
            input=input_bytes,
            capture_output=True,
            timeout=5.0,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return 127, ""
    out = proc.stdout.decode("utf-8", errors="replace")
    return proc.returncode, out


def bridge_write_wayland(
    seq: str,
    *,
    max_bytes: int = DEFAULT_MAX_OSC52_BYTES,
    which: Callable[[str], str | None] = shutil.which,
    runner: Callable[..., tuple[int, str]] = _default_runner,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Decode OSC 52 and forward sanitized text to `wl-copy` when Wayland is live."""
    decoded = decode_osc52(seq, max_bytes=max_bytes)
    environ = os.environ if env is None else env
    wl_copy = which("wl-copy")
    if not wl_copy or not environ.get("WAYLAND_DISPLAY"):
        return {
            "schema": SCHEMA_VERSION,
            "status": "skipped:no-wayland-clipboard",
            "selection": decoded["selection"],
            "byte_len": decoded["byte_len"],
        }
    cmd = [wl_copy]
    if "p" in decoded["selection"]:
        cmd.append("--primary")
    rc, _ = runner(cmd, input_bytes=decoded["text"].encode("utf-8"))
    if rc != 0:
        return {
            "schema": SCHEMA_VERSION,
            "status": "fail",
            "rc": rc,
            "selection": decoded["selection"],
            "byte_len": decoded["byte_len"],
        }
    return {
        "schema": SCHEMA_VERSION,
        "status": "pass",
        "selection": decoded["selection"],
        "byte_len": decoded["byte_len"],
    }


def _detect_generation(readlink: Callable[[str], str] = os.readlink) -> str:
    try:
        target = readlink("/run/current-system")
    except OSError:
        return "gen:unknown"
    base = Path(target).name
    return f"sys:{base[:20]}" if base else "gen:unknown"


def _detect_zfs_health(runner: Callable[..., tuple[int, str]] = _default_runner) -> str:
    rc, out = runner(["zpool", "status", "-x"])
    if rc != 0:
        return "zfs:unknown"
    text = out.strip()
    if not text:
        return "zfs:unknown"
    if "all pools are healthy" in text.lower():
        return "zfs:healthy"
    first = text.splitlines()[0].strip()
    return f"zfs:degraded({first[:24]})"


def _detect_latest_snapshot(runner: Callable[..., tuple[int, str]] = _default_runner) -> str:
    rc, out = runner(["zfs", "list", "-H", "-t", "snapshot", "-o", "name", "-S", "creation"])
    if rc != 0:
        return "snap:none"
    for line in out.splitlines():
        name = line.strip()
        if "@" in name:
            return f"snap:@{name.split('@', 1)[1][:24]}"
    return "snap:none"


def _detect_ip(runner: Callable[..., tuple[int, str]] = _default_runner) -> str:
    rc, out = runner(["ip", "-br", "addr"])
    if rc != 0:
        return "net:unknown"
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[0] != "lo" and parts[1].upper() == "UP":
            addr = parts[2].split("/", 1)[0]
            return f"net:{parts[0]}={addr}"
    return "net:loopback"


def _detect_keymap(
    env: Mapping[str, str] | None = None,
    runner: Callable[..., tuple[int, str]] = _default_runner,
) -> str:
    environ = os.environ if env is None else env
    override = environ.get("ELYSIAN_XKB_LAYOUT")
    if override:
        return f"kb:{override[:12]}"
    rc, out = runner(["localectl", "status"])
    if rc == 0:
        for line in out.splitlines():
            stripped = line.strip()
            if stripped.startswith("X11 Layout:") or stripped.startswith("VC Keymap:"):
                val = stripped.split(":", 1)[1].strip()
                if val and val != "(unset)":
                    return f"kb:{val[:12]}"
    return "kb:us"


def collect_status_bar(
    *,
    env: Mapping[str, str] | None = None,
    runner: Callable[..., tuple[int, str]] = _default_runner,
    readlink: Callable[[str], str] = os.readlink,
) -> dict[str, Any]:
    """Collect read-only status metadata for the modern boot/VT console bar."""
    return {
        "schema": SCHEMA_VERSION,
        "read_only": True,
        "zfs": _detect_zfs_health(runner),
        "generation": _detect_generation(readlink),
        "rollback_hint": _detect_latest_snapshot(runner),
        "network": _detect_ip(runner),
        "keymap": _detect_keymap(env, runner),
    }


def format_status_bar(
    status: Mapping[str, Any],
    *,
    width: int = 80,
    high_contrast: bool = False,
) -> str:
    """Format status metadata into a bounded single-line console bar."""
    parts = [
        str(status.get("zfs", "zfs:unknown")),
        str(status.get("generation", "gen:unknown")),
        str(status.get("rollback_hint", "snap:none")),
        str(status.get("network", "net:unknown")),
        str(status.get("keymap", "kb:us")),
    ]
    line = " | ".join(parts)
    if width > 0 and len(line) > width:
        line = line[: max(0, width - 3)] + "..." if width > 3 else line[:width]
    if high_contrast:
        return f"[AAA] {line}" if width <= 0 or len(line) + 6 <= width else line
    return line


def run_self_test() -> dict[str, Any]:
    """Execute deterministic offline OSC 52 and status-bar self-tests."""
    sample = "hello elysian clipboard\nline 2"
    seq = encode_osc52(sample, selection="c")
    dec = decode_osc52(seq)
    assert dec["text"] == sample
    assert dec["selection"] == "c"
    assert dec["byte_len"] == len(sample.encode("utf-8"))

    for bad in (
        "bad\x1b[31mseq",
        "bad\x07bell",
        "bad\x7fdel",
        "A" * (DEFAULT_MAX_OSC52_BYTES + 1),
    ):
        try:
            encode_osc52(bad)
            raise AssertionError("expected Osc52Error")
        except Osc52Error:
            pass

    bar = format_status_bar(
        {
            "zfs": "zfs:healthy",
            "generation": "sys:nixos-gen-1",
            "rollback_hint": "snap:@pre-upgrade",
            "network": "net:loopback",
            "keymap": "kb:us",
        },
        width=120,
        high_contrast=True,
    )
    assert "[AAA]" in bar and "zfs:healthy" in bar
    return {"schema": SCHEMA_VERSION, "self_test": "ok", "status_bar_sample": bar}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_enc = sub.add_parser("osc52-encode", help="Encode UTF-8 stdin or text to OSC 52")
    p_enc.add_argument("--selection", default="c")
    p_enc.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_OSC52_BYTES)
    p_enc.add_argument("--st", action="store_true", help="Terminate with ST (ESC \\) instead of BEL")
    p_enc.add_argument("--text", default=None)

    p_dec = sub.add_parser("osc52-decode", help="Strictly decode and sanitize an OSC 52 sequence")
    p_dec.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_OSC52_BYTES)
    p_dec.add_argument("--seq", required=True)

    p_bar = sub.add_parser("status-bar", help="Emit read-only console status bar")
    p_bar.add_argument("--json", action="store_true")
    p_bar.add_argument("--width", type=int, default=100)
    p_bar.add_argument("--high-contrast", action="store_true")

    sub.add_parser("self-test", help="Run offline safety and codec self-tests")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "osc52-encode":
            text = sys.stdin.read() if args.text is None else args.text
            sys.stdout.write(encode_osc52(text, selection=args.selection, max_bytes=args.max_bytes, use_st=args.st))
            return 0
        if args.cmd == "osc52-decode":
            print(json.dumps(decode_osc52(args.seq, max_bytes=args.max_bytes), indent=2))
            return 0
        if args.cmd == "status-bar":
            status = collect_status_bar()
            if args.json:
                print(json.dumps(status, indent=2))
            else:
                print(format_status_bar(status, width=args.width, high_contrast=args.high_contrast))
            return 0
        print(json.dumps(run_self_test(), indent=2))
        return 0
    except Osc52Error as exc:
        print(json.dumps({"schema": SCHEMA_VERSION, "error": str(exc)}, indent=2), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
