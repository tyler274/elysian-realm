"""Unit tests for installer_ux_vm.py UX rubric audit and QEMU command builder."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

import installer_ux_vm as ux


def _write_synthetic_capture(base: Path, *, bad_contrast: bool = False, drop_locked: bool = False) -> None:
    frames = []
    for step in range(1, 7):
        w, h = 1280, 800
        svg_name = f"step{step}_1280x800@1x.svg"
        ppm_name = f"step{step}_1280x800@1x.ppm"
        extra = ""
        if step == 2:
            if drop_locked:
                extra = (
                    '<rect data-control="disk-0" data-locked="false" data-badge="SCRATCH" '
                    'x="276" y="180" width="900" height="80"/>'
                )
            else:
                extra = (
                    '<rect data-control="disk-0" data-locked="true" data-badge="RED LOCKED" '
                    'x="276" y="180" width="900" height="80"/>'
                    '<text>[RED LOCKED] nvme-agents 1.81T (agents, 18 features)</text>'
                    '<rect data-control="disk-1" data-locked="true" data-badge="RED LOCKED" '
                    'x="276" y="270" width="900" height="80"/>'
                    '<text>[RED LOCKED] nvme-rpool 3.59T (rpool, 19 features)</text>'
                )
        right = (
            '<rect data-control="confirm-install" x="1040" y="728" width="213" height="60"/>'
            if step == 6
            else '<rect data-control="next" x="1040" y="728" width="213" height="60"/>'
        )
        svg = (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}">'
            '<rect data-control="back" x="20" y="728" width="213" height="60"/>'
            '<rect data-control="toggle-assistant" x="533" y="728" width="213" height="60"/>'
            f"{right}{extra}</svg>"
        )
        (base / svg_name).write_text(svg, encoding="utf-8")
        (base / ppm_name).write_bytes(f"P6\n{w} {h}\n255\n".encode("ascii") + b"\x00" * (w * h * 3))
        frames.append(
            {
                "step": step,
                "theme": "high-contrast-aaa" if step == 2 else "elysia",
                "width": w,
                "height": h,
                "scale": 1,
                "layout_valid": True,
                "min_contrast_x100": 300 if bad_contrast else 720,
                "svg": svg_name,
                "ppm": ppm_name,
            }
        )
        for cols, rows in ((80, 24), (120, 40)):
            lines = []
            for r in range(rows):
                if step == 2 and r == 0:
                    s = "[RED LOCKED] agents rpool"
                else:
                    s = f"Step {step} row {r}"
                lines.append(s.ljust(cols)[:cols])
            (base / f"step{step}_tui_{cols}x{rows}.txt").write_text(
                "\n".join(lines), encoding="utf-8"
            )
    (base / "manifest.json").write_text(
        json.dumps({"schema": "elysia-install-gui-manifest-v1", "frames": frames}),
        encoding="utf-8",
    )


class InstallerUxVmTests(unittest.TestCase):
    def test_valid_capture_passes_full_rubric(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            _write_synthetic_capture(d)
            report = ux.audit_capture_dir(d)
            self.assertEqual(report["verdict"], "pass", report["errors"])
            self.assertEqual(report["tui_frames_checked"], 12)
            self.assertEqual(report["locked_pools_verified"], ["agents", "rpool"])
            self.assertTrue(report["wcag_aaa_verified"])
            self.assertEqual(report["vm_live_status"], "skipped:no-vm-image")

    def test_low_contrast_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            _write_synthetic_capture(d, bad_contrast=True)
            report = ux.audit_capture_dir(d)
            self.assertEqual(report["verdict"], "fail")
            self.assertTrue(any("contrast" in e for e in report["errors"]))

    def test_missing_red_locked_badge_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            _write_synthetic_capture(d, drop_locked=True)
            report = ux.audit_capture_dir(d)
            self.assertEqual(report["verdict"], "fail")
            self.assertTrue(any("locked" in e.lower() for e in report["errors"]))

    def test_overlapping_controls_fail_closed(self) -> None:
        a = {"id": "a", "x": 10, "y": 10, "w": 100, "h": 40}
        b = {"id": "b", "x": 50, "y": 20, "w": 100, "h": 40}
        c = {"id": "c", "x": 120, "y": 10, "w": 100, "h": 40}
        self.assertTrue(ux.rects_overlap(a, b))
        self.assertFalse(ux.rects_overlap(a, c))

    def test_qemu_command_includes_q35_virtio_gpu_pty(self) -> None:
        cmd = ux.build_qemu_virtio_gpu_command(width=1920, height=1080)
        joined = " ".join(cmd)
        self.assertIn("q35,kernel-irqchip=split", joined)
        self.assertIn("virtio-gpu-pci,xres=1920,yres=1080", joined)
        self.assertIn("-serial pty", joined)
        self.assertIn("usb-kbd", joined)


if __name__ == "__main__":
    unittest.main()
