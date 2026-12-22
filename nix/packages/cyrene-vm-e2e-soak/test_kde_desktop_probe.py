#!/usr/bin/env python3
"""Unit tests for `kde_desktop_probe.py` (pass, NixOS wrapped names, failures, skips, validation)."""

from __future__ import annotations

import json
import pathlib
import tempfile
import unittest

from kde_desktop_probe import (
    SCHEMA,
    main,
    run_kde_probe,
    validate_kde_probe_report,
)

WPCTL_HEALTHY = """\
PipeWire 'pipewire-0' [1.4.2, elysian@elysian-kde]

Audio
 ├─ Devices:
 │      42. Built-in Audio [alsa]
 │
 ├─ Sinks:
 │  *   48. Built-in Audio Analog Stereo [vol: 0.70]
 │
 ├─ Sources:
 │  *   49. Built-in Audio Analog Stereo [vol: 1.00]
 │
 └─ Streams:

Video
 ├─ Devices:
 └─ Streams:
"""

WPCTL_NO_SINKS = """\
PipeWire 'pipewire-0' [1.4.2, elysian@elysian-kde]

Audio
 ├─ Devices:
 ├─ Sinks:
 │
 ├─ Sources:
 └─ Streams:
"""


def _healthy_fakes():
    procs = [
        {"pid": 100, "comm": "kwin_wayland", "state": "S", "cmdline": ["/run/current-system/sw/bin/kwin_wayland"]},
        # Simulate NixOS 15-char truncated `.plasmashell-wrapped` and `.xdg-desktop-portal-kde-wrapped`.
        {
            "pid": 101,
            "comm": ".plasmashell-wr",
            "state": "S",
            "cmdline": ["/nix/store/abc-plasma-workspace/bin/.plasmashell-wrapped"],
        },
        {"pid": 102, "comm": "pipewire", "state": "S", "cmdline": ["/nix/store/def-pipewire/bin/pipewire"]},
        {"pid": 103, "comm": "wireplumber", "state": "S", "cmdline": ["/nix/store/ghi-wireplumber/bin/wireplumber"]},
        {
            "pid": 104,
            "comm": ".xdg-desktop-po",
            "state": "S",
            "cmdline": ["/nix/store/jkl-xdg-desktop-portal-kde/libexec/.xdg-desktop-portal-kde-wrapped"],
        },
        {
            "pid": 105,
            "comm": "NetworkManager",
            "state": "S",
            "cmdline": ["/nix/store/mno-networkmanager/bin/NetworkManager"],
        },
        {
            "pid": 106,
            "comm": ".konsole-wrappe",
            "state": "S",
            "cmdline": ["/nix/store/pqr-konsole/bin/.konsole-wrapped"],
        },
    ]

    def run_cmd(argv: list[str], _timeout: float, _env: dict[str, str] | None) -> tuple[int, str, str]:
        if argv == ["systemctl", "is-active", "graphical.target"]:
            return 0, "active\n", ""
        if argv == ["systemctl", "is-active", "sddm.service"]:
            return 0, "active\n", ""
        if argv == ["systemctl", "--failed", "--no-legend"]:
            return 0, "", ""
        if argv[:4] == ["systemctl", "--user", "-M", "elysian@"]:
            return 0, "", ""
        if argv == ["coredumpctl", "list", "--no-legend"]:
            return 1, "", "No coredumps found.\n"
        if argv == ["journalctl", "-p", "err", "-b", "--no-pager"]:
            return 0, "-- No entries --\n", ""
        if argv == ["wpctl", "status"]:
            return 0, WPCTL_HEALTHY, ""
        return 127, "", f"unexpected: {argv}"

    def check_socket(path: str) -> tuple[bool, str]:
        if path == "/run/user/1000/wayland-0":
            return True, f"unix socket present: {path}"
        return False, f"socket missing: {path}"

    return run_cmd, lambda: list(procs), check_socket, lambda u: 1000 if u == "elysian" else None


class KdeDesktopProbeTests(unittest.TestCase):
    def test_all_probes_pass_with_nixos_wrapped_names(self) -> None:
        run_cmd, list_procs, check_sock, resolve_uid = _healthy_fakes()
        report = run_kde_probe(
            launched_app="konsole",
            run_cmd=run_cmd,
            list_procs=list_procs,
            check_socket=check_sock,
            resolve_uid=resolve_uid,
        )
        self.assertEqual(report["schema"], SCHEMA)
        self.assertTrue(report["read_only"])
        self.assertTrue(report["accounting_ok"])
        self.assertEqual(validate_kde_probe_report(report), [])
        self.assertEqual(report["overall"], {"verdict": "pass", "exit_code": 0})
        self.assertEqual(report["counts"], {"pass": 10, "fail": 0, "skip": 0, "total": 10})
        self.assertEqual(report["failed_system_units"], [])
        self.assertEqual(report["failed_user_units"], [])
        self.assertEqual(report["coredumps"], [])
        self.assertEqual(report["journal_err_lines"], [])
        self.assertEqual(len(report["audio_sinks"]), 1)
        audio = next(p for p in report["checks"] if p["name"] == "pipewire_audio_sink")
        self.assertEqual(audio["data"]["sink_count"], 1)
        self.assertTrue(audio["data"]["has_default_sink"])

    def test_omitted_app_reports_honest_incomplete(self) -> None:
        run_cmd, list_procs, check_sock, resolve_uid = _healthy_fakes()
        report = run_kde_probe(
            run_cmd=run_cmd,
            list_procs=list_procs,
            check_socket=check_sock,
            resolve_uid=resolve_uid,
        )
        self.assertEqual(validate_kde_probe_report(report), [])
        self.assertEqual(report["overall"], {"verdict": "incomplete", "exit_code": 2})
        self.assertEqual(report["counts"], {"pass": 9, "fail": 0, "skip": 1, "total": 10})

    def test_failed_units_coredumps_and_journal_errors_fail_closed(self) -> None:
        base_cmd, list_procs, check_sock, resolve_uid = _healthy_fakes()

        def failing_cmd(argv: list[str], timeout: float, env: dict[str, str] | None):
            if argv == ["systemctl", "--failed", "--no-legend"]:
                return 0, "sddm.service loaded failed failed Display Manager\n", ""
            if argv[:4] == ["systemctl", "--user", "-M", "elysian@"]:
                return 0, "xdg-desktop-portal-kde.service loaded failed failed Portal\n", ""
            if argv == ["coredumpctl", "list", "--no-legend"]:
                return 0, "Mon 2026-12-21 16:00:00 UTC 101 1000 1000 SIGSEGV present /bin/plasmashell\n", ""
            if argv == ["journalctl", "-p", "err", "-b", "--no-pager"]:
                return 0, "Dec 21 16:00:01 host kwin_wayland[100]: DRM atomic commit failed\n", ""
            if argv == ["wpctl", "status"]:
                return 0, WPCTL_NO_SINKS, ""
            return base_cmd(argv, timeout, env)

        report = run_kde_probe(
            launched_app="konsole",
            run_cmd=failing_cmd,
            list_procs=list_procs,
            check_socket=check_sock,
            resolve_uid=resolve_uid,
        )
        self.assertEqual(validate_kde_probe_report(report), [])
        self.assertEqual(report["overall"], {"verdict": "fail", "exit_code": 1})
        self.assertEqual(report["counts"]["fail"], 5)
        journal = next(p for p in report["checks"] if p["name"] == "journal_errors")
        self.assertEqual(journal["data"]["error_count"], 1)
        self.assertIn("DRM atomic commit failed", journal["data"]["errors"][0])
        self.assertEqual(len(report["journal_err_lines"]), 1)
        self.assertEqual(len(report["failed_system_units"]), 1)
        self.assertEqual(len(report["failed_user_units"]), 1)
        self.assertEqual(len(report["coredumps"]), 1)

    def test_zombie_launched_app_and_missing_plasma_fail(self) -> None:
        run_cmd, base_procs, check_sock, resolve_uid = _healthy_fakes()

        def zombie_procs():
            items = [p for p in base_procs() if p["pid"] != 101]
            items = [dict(p, state="Z") if p["pid"] == 106 else p for p in items]
            return items

        report = run_kde_probe(
            launched_app="konsole",
            run_cmd=run_cmd,
            list_procs=zombie_procs,
            check_socket=check_sock,
            resolve_uid=resolve_uid,
        )
        self.assertEqual(validate_kde_probe_report(report), [])
        by_name = {p["name"]: p["status"] for p in report["checks"]}
        self.assertEqual(by_name["kde_session_processes"], "fail")
        self.assertEqual(by_name["launched_app_alive"], "fail")

    def test_missing_binaries_report_skipped_not_pass(self) -> None:
        _, list_procs, check_sock, resolve_uid = _healthy_fakes()
        report = run_kde_probe(
            launched_app="konsole",
            run_cmd=lambda _a, _t, _e: (127, "", "not found"),
            list_procs=list_procs,
            check_socket=check_sock,
            resolve_uid=resolve_uid,
        )
        self.assertEqual(validate_kde_probe_report(report), [])
        self.assertEqual(report["overall"], {"verdict": "incomplete", "exit_code": 2})
        self.assertEqual(report["counts"]["skip"], 7)

    def test_validator_rejects_bool_counts_missing_overall_and_tampering(self) -> None:
        run_cmd, list_procs, check_sock, resolve_uid = _healthy_fakes()
        report = run_kde_probe(
            launched_app="konsole",
            run_cmd=run_cmd,
            list_procs=list_procs,
            check_socket=check_sock,
            resolve_uid=resolve_uid,
        )
        self.assertEqual(validate_kde_probe_report(report), [])

        bool_counts = dict(report)
        bool_counts["counts"] = dict(report["counts"], fail=False)
        self.assertTrue(validate_kde_probe_report(bool_counts))

        no_overall = dict(report)
        del no_overall["overall"]
        self.assertTrue(validate_kde_probe_report(no_overall))

        bad_ro = dict(report, read_only=False)
        self.assertTrue(validate_kde_probe_report(bad_ro))

        bad_exit = dict(report, overall={"verdict": "pass", "exit_code": True})
        self.assertTrue(validate_kde_probe_report(bad_exit))

        bad_acct = dict(report, accounting_ok=False)
        self.assertTrue(validate_kde_probe_report(bad_acct))

    def test_cli_out_writes_valid_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_path = pathlib.Path(td) / "kde.json"
            rc = main(["--out", str(out_path), "--quiet", "--runtime-dir", td])
            self.assertIn(rc, (0, 1, 2))
            data = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(validate_kde_probe_report(data), [])


if __name__ == "__main__":
    unittest.main()
