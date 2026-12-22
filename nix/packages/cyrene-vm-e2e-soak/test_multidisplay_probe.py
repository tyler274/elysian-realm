#!/usr/bin/env python3
"""Unit tests for `multidisplay_probe.py` (dual-head, mixed scale, hotplug, validation)."""

from __future__ import annotations

import json
import pathlib
import tempfile
import unittest

from multidisplay_probe import (
    SCHEMA,
    main,
    outputs_non_overlapping,
    run_multidisplay_probe,
    validate_multidisplay_report,
)


def _dual_outputs_json(
    *,
    v2_enabled: bool = True,
    v2_pos: tuple[int, int] = (1280, 0),
    v2_size: tuple[int, int] = (1280, 800),
    v2_scale: float = 1.0,
) -> str:
    return json.dumps(
        {
            "outputs": [
                {
                    "name": "Virtual-1",
                    "enabled": True,
                    "connected": True,
                    "pos": {"x": 0, "y": 0},
                    "size": {"width": 1280, "height": 800},
                    "scale": 1.0,
                },
                {
                    "name": "Virtual-2",
                    "enabled": v2_enabled,
                    "connected": True,
                    "pos": {"x": v2_pos[0], "y": v2_pos[1]},
                    "size": {"width": v2_size[0], "height": v2_size[1]},
                    "scale": v2_scale,
                },
            ]
        }
    )


def _fakes(kscreen_json: str, *, journal: str = "-- No entries --\n", apps_present: bool = True):
    procs = [
        {
            "pid": 100,
            "comm": ".konsole-wrappe",
            "state": "S",
            "cmdline": ["/nix/store/a-konsole/bin/.konsole-wrapped"],
        },
        {
            "pid": 101,
            "comm": ".dolphin-wrappe",
            "state": "S",
            "cmdline": ["/nix/store/b-dolphin/bin/.dolphin-wrapped"],
        },
    ] if apps_present else []

    def run_cmd(argv: list[str], _timeout: float, _env: dict[str, str] | None):
        if "kscreen-doctor" in argv:
            return 0, f"\x1b[32m{kscreen_json}\x1b[0m", ""
        if argv == ["systemctl", "--failed", "--no-legend"]:
            return 0, "", ""
        if argv[:4] == ["systemctl", "--user", "-M", "elysian@"]:
            return 0, "", ""
        if argv == ["coredumpctl", "list", "--no-legend"]:
            return 1, "", "No coredumps found.\n"
        if argv == ["journalctl", "-p", "err", "-b", "--no-pager"]:
            return 0, journal, ""
        return 127, "", f"unexpected: {argv}"

    return run_cmd, lambda: list(procs), lambda u: 1000 if u == "elysian" else None


class MultidisplayProbeTests(unittest.TestCase):
    def test_verify_dual_head_extended_passes(self) -> None:
        run_cmd, procs, uid = _fakes(
            _dual_outputs_json(),
            journal="Dec 21 17:00:00 h dbus-broker-launch[42]: Ignoring duplicate name 'org.foo' in service file '/nix/store/abc-foo.service'\n",
        )
        report = run_multidisplay_probe(
            mode="verify",
            apps=["konsole", "dolphin"],
            use_runuser=False,
            run_cmd=run_cmd,
            list_procs=procs,
            resolve_uid=uid,
        )
        self.assertEqual(report["schema"], SCHEMA)
        self.assertTrue(report["non_overlapping"])
        self.assertTrue(report["accounting_ok"])
        self.assertEqual(validate_multidisplay_report(report), [])
        # mixed_mode_and_scale is skipped in verify mode -> incomplete (exit 2)
        self.assertEqual(report["overall"], {"verdict": "incomplete", "exit_code": 2})
        by_name = {c["name"]: c["status"] for c in report["checks"]}
        self.assertEqual(by_name["kscreen_outputs"], "pass")
        self.assertEqual(by_name["extended_geometry"], "pass")
        self.assertEqual(by_name["apps_alive"], "pass")
        self.assertEqual(by_name["journal_errors"], "pass")
        self.assertEqual(by_name["mixed_mode_and_scale"], "skipped")

    def test_mixed_mode_and_fractional_scale_passes(self) -> None:
        run_cmd, procs, uid = _fakes(
            _dual_outputs_json(v2_pos=(1280, 0), v2_size=(1920, 1080), v2_scale=1.25)
        )
        report = run_multidisplay_probe(
            mode="mixed",
            mixed_mode="1920x1080",
            mixed_scale=1.25,
            apps=["konsole", "dolphin"],
            use_runuser=False,
            run_cmd=run_cmd,
            list_procs=procs,
            resolve_uid=uid,
        )
        self.assertEqual(validate_multidisplay_report(report), [])
        self.assertEqual(report["overall"], {"verdict": "pass", "exit_code": 0})
        self.assertEqual(report["counts"], {"pass": 8, "fail": 0, "skip": 0, "total": 8})

    def test_overlapping_mirror_geometry_fails(self) -> None:
        run_cmd, procs, uid = _fakes(_dual_outputs_json(v2_pos=(0, 0)))
        report = run_multidisplay_probe(
            mode="verify",
            apps=["konsole"],
            use_runuser=False,
            run_cmd=run_cmd,
            list_procs=procs,
            resolve_uid=uid,
        )
        self.assertEqual(validate_multidisplay_report(report), [])
        self.assertFalse(report["non_overlapping"])
        self.assertEqual(report["overall"], {"verdict": "fail", "exit_code": 1})

    def test_hotplug_off_and_on_lifecycle(self) -> None:
        off_cmd, procs, uid = _fakes(_dual_outputs_json(v2_enabled=False))
        off_rep = run_multidisplay_probe(
            mode="hotplug-off",
            apps=["konsole", "dolphin"],
            use_runuser=False,
            run_cmd=off_cmd,
            list_procs=procs,
            resolve_uid=uid,
        )
        self.assertEqual(validate_multidisplay_report(off_rep), [])
        by_name = {c["name"]: c["status"] for c in off_rep["checks"]}
        self.assertEqual(by_name["extended_geometry"], "pass")
        self.assertEqual(by_name["apps_alive"], "pass")

        on_cmd, procs2, uid2 = _fakes(_dual_outputs_json(v2_enabled=True))
        on_rep = run_multidisplay_probe(
            mode="hotplug-on",
            apps=["konsole", "dolphin"],
            use_runuser=False,
            run_cmd=on_cmd,
            list_procs=procs2,
            resolve_uid=uid2,
        )
        self.assertEqual(validate_multidisplay_report(on_rep), [])
        self.assertTrue(on_rep["non_overlapping"])
        by_name_on = {c["name"]: c["status"] for c in on_rep["checks"]}
        self.assertEqual(by_name_on["extended_geometry"], "pass")

    def test_real_journal_error_and_missing_app_fail(self) -> None:
        run_cmd, procs, uid = _fakes(
            _dual_outputs_json(),
            journal="Dec 21 17:01:00 h kwin_wayland[99]: Page flip failed\n",
            apps_present=False,
        )
        report = run_multidisplay_probe(
            mode="verify",
            apps=["konsole"],
            use_runuser=False,
            run_cmd=run_cmd,
            list_procs=procs,
            resolve_uid=uid,
        )
        self.assertEqual(validate_multidisplay_report(report), [])
        self.assertEqual(report["overall"], {"verdict": "fail", "exit_code": 1})
        by_name = {c["name"]: c["status"] for c in report["checks"]}
        self.assertEqual(by_name["apps_alive"], "fail")
        self.assertEqual(by_name["journal_errors"], "fail")

    def test_validator_rejects_bool_counts_and_tampering(self) -> None:
        run_cmd, procs, uid = _fakes(
            _dual_outputs_json(v2_size=(1920, 1080), v2_scale=1.25)
        )
        rep = run_multidisplay_probe(
            mode="mixed",
            mixed_mode="1920x1080",
            mixed_scale=1.25,
            apps=["konsole"],
            use_runuser=False,
            run_cmd=run_cmd,
            list_procs=procs,
            resolve_uid=uid,
        )
        self.assertEqual(validate_multidisplay_report(rep), [])
        bad_bool = dict(rep, counts=dict(rep["counts"], fail=False))
        self.assertTrue(validate_multidisplay_report(bad_bool))
        bad_acct = dict(rep, accounting_ok=False)
        self.assertTrue(validate_multidisplay_report(bad_acct))
        bad_exit = dict(rep, overall={"verdict": "pass", "exit_code": True})
        self.assertTrue(validate_multidisplay_report(bad_exit))

    def test_logical_scale_non_overlapping_helper(self) -> None:
        # Output 1: 1280x800@1.0 -> logical [0..1280, 0..800]
        # Output 2: 1920x1080@1.5 -> logical [1280..2560, 0..720]
        outs = [
            {"name": "Virtual-1", "pos": {"x": 0, "y": 0}, "size": {"width": 1280, "height": 800}, "scale": 1.0},
            {"name": "Virtual-2", "pos": {"x": 1280, "y": 0}, "size": {"width": 1920, "height": 1080}, "scale": 1.5},
        ]
        self.assertTrue(outputs_non_overlapping(outs))
        outs[1]["pos"]["x"] = 1200
        self.assertFalse(outputs_non_overlapping(outs))

    def test_cli_out_writes_valid_report(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_path = pathlib.Path(td) / "md.json"
            rc = main(["--out", str(out_path), "--quiet", "--runtime-dir", td])
            self.assertIn(rc, (0, 1, 2))
            data = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(validate_multidisplay_report(data), [])


if __name__ == "__main__":
    unittest.main()
