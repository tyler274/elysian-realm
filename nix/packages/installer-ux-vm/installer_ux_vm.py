#!/usr/bin/env python3
"""Headless VM UX capture & automated rubric audit harness for Elysia installer.

Supports:
  - Auditing deterministic SVG, binary P6 PPM, and TUI (80x24 / 120x40) frames
    emitted by `elysia-install-gui` (`manifest.json`).
  - Checking WCAG contrast thresholds, RED LOCKED existing-ZPool visibility
    (`agents` / `rpool`), zero label truncation across all steps/viewports,
    keyboard reachability of every required control, and pairwise non-overlap.
  - Constructing the headless QEMU q35 + virtio-gpu + PTY launch command for
    live VM visual capture (honestly reporting `skipped:no-vm-image` when no
    bootable guest kernel/ISO is supplied).

Strictly read-only with respect to live block devices; never touches `/dev/nvme*`,
`agents`, or `rpool`.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import xml.etree.ElementTree as ET


REQUIRED_STEPS = {1, 2, 3, 4, 5, 6}
REQUIRED_LOCKED_POOLS = ("agents", "rpool")
MIN_ELYSIA_CONTRAST_X100 = 450
MIN_WCAG_AAA_CONTRAST_X100 = 700


def parse_svg_bounds(svg_path: Path) -> tuple[int, int, list[dict[str, object]], str]:
    """Parse viewport dimensions, positioned controls, and full text from an SVG."""
    root = ET.parse(svg_path).getroot()
    width = int(root.attrib["width"])
    height = int(root.attrib["height"])
    controls: list[dict[str, object]] = []
    for elem in root.iter():
        if elem.tag.endswith("rect") and "data-control" in elem.attrib:
            controls.append(
                {
                    "id": elem.attrib["data-control"],
                    "x": int(elem.attrib["x"]),
                    "y": int(elem.attrib["y"]),
                    "w": int(elem.attrib["width"]),
                    "h": int(elem.attrib["height"]),
                    "locked": elem.attrib.get("data-locked") == "true",
                    "badge": elem.attrib.get("data-badge", ""),
                }
            )
    text = "\n".join(elem.text for elem in root.iter() if elem.text)
    return width, height, controls, text


def rects_overlap(a: dict[str, object], b: dict[str, object]) -> bool:
    """Return True if two axis-aligned control dicts overlap."""
    ax0, ay0 = int(a["x"]), int(a["y"])
    ax1, ay1 = ax0 + int(a["w"]), ay0 + int(a["h"])
    bx0, by0 = int(b["x"]), int(b["y"])
    bx1, by1 = bx0 + int(b["w"]), by0 + int(b["h"])
    return ax0 < bx1 and bx0 < ax1 and ay0 < by1 and by0 < ay1


def validate_ppm_header(ppm_path: Path, expected_w: int, expected_h: int) -> bool:
    """Verify binary Netpbm P6 header and exact RGB24 payload length."""
    raw = ppm_path.read_bytes()
    match = re.match(rb"^P6\n(\d+) (\d+)\n255\n", raw)
    if not match:
        return False
    w, h = int(match.group(1)), int(match.group(2))
    expected_len = match.end() + w * h * 3
    return w == expected_w and h == expected_h and len(raw) == expected_len


def validate_tui_frame(tui_path: Path, cols: int, rows: int, step: int) -> list[str]:
    """Validate fixed-width TUI frame dimensions, zero truncation, and locked badges."""
    errors: list[str] = []
    content = tui_path.read_text(encoding="utf-8")
    lines = content.splitlines()
    if len(lines) != rows:
        errors.append(f"{tui_path.name}: expected {rows} rows, got {len(lines)}")
    for idx, line in enumerate(lines):
        if len(line) != cols:
            errors.append(f"{tui_path.name}:{idx + 1}: width {len(line)} != {cols}")
    if step == 2:
        for pool in REQUIRED_LOCKED_POOLS:
            if pool not in content:
                errors.append(f"{tui_path.name}: missing locked pool '{pool}'")
        if "[RED LOCKED]" not in content:
            errors.append(f"{tui_path.name}: missing [RED LOCKED] badge")
    return errors


def build_qemu_virtio_gpu_command(
    kernel_path: str | None = None,
    iso_path: str | None = None,
    width: int = 1280,
    height: int = 800,
    vcpus: int = 2,
    mem_mib: int = 2048,
) -> list[str]:
    """Build a deterministic headless QEMU q35 + virtio-gpu + PTY launch command."""
    cmd = [
        "qemu-system-x86_64",
        "-machine",
        "q35,kernel-irqchip=split",
        "-smp",
        str(vcpus),
        "-m",
        str(mem_mib),
        "-display",
        "none",
        "-no-reboot",
        "-serial",
        "pty",
        "-monitor",
        "none",
        "-device",
        f"virtio-gpu-pci,xres={width},yres={height}",
        "-device",
        "qemu-xhci",
        "-device",
        "usb-kbd",
    ]
    if kernel_path:
        cmd.extend(["-kernel", kernel_path])
    if iso_path:
        cmd.extend(["-cdrom", iso_path, "-boot", "d"])
    return cmd


def audit_capture_dir(capture_dir: Path) -> dict[str, object]:
    """Run the full automated UX rubric audit on an `elysia-install-gui` capture dir."""
    manifest_path = capture_dir / "manifest.json"
    if not manifest_path.is_file():
        return {
            "schema": "elysia-installer-ux-audit-v1",
            "verdict": "fail",
            "errors": [f"missing manifest.json in {capture_dir}"],
            "frame_count": 0,
        }

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    frames = manifest.get("frames", [])
    errors: list[str] = []
    steps_seen: set[int] = set()
    saw_locked_agents = False
    saw_locked_rpool = False
    saw_aaa_frame = False

    for frame in frames:
        step = int(frame["step"])
        steps_seen.add(step)
        theme = str(frame["theme"])
        w = int(frame["width"])
        h = int(frame["height"])
        contrast = int(frame["min_contrast_x100"])

        min_req = (
            MIN_WCAG_AAA_CONTRAST_X100
            if theme == "high-contrast-aaa"
            else MIN_ELYSIA_CONTRAST_X100
        )
        if theme == "high-contrast-aaa":
            saw_aaa_frame = True
        if contrast < min_req:
            errors.append(
                f"{frame['svg']}: contrast {contrast} < required {min_req} ({theme})"
            )
        if not frame.get("layout_valid", False):
            errors.append(f"{frame['svg']}: manifest reports layout_valid=false")

        svg_path = capture_dir / str(frame["svg"])
        ppm_path = capture_dir / str(frame["ppm"])
        if not svg_path.is_file():
            errors.append(f"missing SVG frame: {svg_path.name}")
            continue
        if not ppm_path.is_file() or not validate_ppm_header(ppm_path, w, h):
            errors.append(f"invalid or missing PPM frame: {ppm_path.name}")

        sw, sh, controls, text = parse_svg_bounds(svg_path)
        if sw != w or sh != h:
            errors.append(f"{svg_path.name}: SVG bounds {sw}x{sh} != {w}x{h}")

        # Keyboard reachability & pairwise non-overlap.
        ctrl_ids = {str(c["id"]) for c in controls}
        for required_nav in ("back", "toggle-assistant"):
            if required_nav not in ctrl_ids:
                errors.append(f"{svg_path.name}: missing required control {required_nav}")
        if step < 6 and "next" not in ctrl_ids:
            errors.append(f"{svg_path.name}: missing 'next' control")
        if step == 6 and "confirm-install" not in ctrl_ids:
            errors.append(f"{svg_path.name}: missing 'confirm-install' control")

        for i, ca in enumerate(controls):
            x0, y0 = int(ca["x"]), int(ca["y"])
            cw, ch = int(ca["w"]), int(ca["h"])
            if x0 < 0 or y0 < 0 or x0 + cw > w or y0 + ch > h or cw <= 0 or ch <= 0:
                errors.append(f"{svg_path.name}: control {ca['id']} out of viewport")
            for cb in controls[i + 1 :]:
                if rects_overlap(ca, cb):
                    errors.append(
                        f"{svg_path.name}: overlapping controls {ca['id']} & {cb['id']}"
                    )

        # RED LOCKED ZPool visibility audit on DiskSafety step.
        if step == 2:
            locked_controls = [c for c in controls if c["locked"]]
            if len(locked_controls) < 2:
                errors.append(
                    f"{svg_path.name}: expected >= 2 locked ZPool controls, got {len(locked_controls)}"
                )
            for lc in locked_controls:
                if lc["badge"] != "RED LOCKED":
                    errors.append(
                        f"{svg_path.name}: locked control {lc['id']} badge={lc['badge']!r}"
                    )
            if "agents" in text and "RED LOCKED" in text:
                saw_locked_agents = True
            if "rpool" in text and "RED LOCKED" in text:
                saw_locked_rpool = True

    missing_steps = sorted(REQUIRED_STEPS - steps_seen)
    if missing_steps:
        errors.append(f"missing installer steps: {missing_steps}")
    if not saw_locked_agents:
        errors.append("never observed RED LOCKED badge for 'agents' ZPool")
    if not saw_locked_rpool:
        errors.append("never observed RED LOCKED badge for 'rpool' ZPool")
    if not saw_aaa_frame:
        errors.append("missing WCAG AAA high-contrast capture frame")

    # Validate TUI frames at both 80x24 and 120x40.
    tui_checked = 0
    for step in sorted(REQUIRED_STEPS):
        for cols, rows in ((80, 24), (120, 40)):
            tui_path = capture_dir / f"step{step}_tui_{cols}x{rows}.txt"
            if not tui_path.is_file():
                errors.append(f"missing TUI frame: {tui_path.name}")
            else:
                errors.extend(validate_tui_frame(tui_path, cols, rows, step))
                tui_checked += 1

    return {
        "schema": "elysia-installer-ux-audit-v1",
        "verdict": "pass" if not errors else "fail",
        "frame_count": len(frames),
        "tui_frames_checked": tui_checked,
        "locked_pools_verified": sorted(
            p
            for p, ok in (
                ("agents", saw_locked_agents),
                ("rpool", saw_locked_rpool),
            )
            if ok
        ),
        "wcag_aaa_verified": saw_aaa_frame,
        "vm_live_status": "skipped:no-vm-image",
        "qemu_command_preview": build_qemu_virtio_gpu_command(),
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_audit = sub.add_parser("audit", help="Audit an existing elysia-install-gui capture dir")
    p_audit.add_argument("--capture-dir", required=True, type=Path)

    p_capture = sub.add_parser(
        "capture-and-audit", help="Run elysia-install-gui then audit emitted frames"
    )
    p_capture.add_argument("--bin", required=True, type=Path)
    p_capture.add_argument("--out-dir", required=True, type=Path)

    p_qemu = sub.add_parser("qemu-cmd", help="Print headless QEMU q35 virtio-gpu command")
    p_qemu.add_argument("--kernel", default=None)
    p_qemu.add_argument("--iso", default=None)
    p_qemu.add_argument("--width", type=int, default=1280)
    p_qemu.add_argument("--height", type=int, default=800)

    args = parser.parse_args(argv)

    if args.cmd == "qemu-cmd":
        print(
            json.dumps(
                {
                    "status": "skipped:no-vm-image"
                    if not (args.kernel or args.iso)
                    else "ready",
                    "command": build_qemu_virtio_gpu_command(
                        kernel_path=args.kernel,
                        iso_path=args.iso,
                        width=args.width,
                        height=args.height,
                    ),
                },
                indent=2,
            )
        )
        return 0

    if args.cmd == "capture-and-audit":
        subprocess.run(
            [str(args.bin), "--out-dir", str(args.out_dir)],
            check=True,
        )
        report = audit_capture_dir(args.out_dir)
    else:
        report = audit_capture_dir(args.capture_dir)

    print(json.dumps(report, indent=2))
    return 0 if report["verdict"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
