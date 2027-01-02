#!/usr/bin/env python3
"""Offline unit tests for scripts/run-firefox-golden-oracle.py (DAB-3679)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import pathlib
import struct
import sys
import tempfile
import unittest
from unittest import mock

SCRIPT_PATH = pathlib.Path(__file__).resolve().parent / "run-firefox-golden-oracle.py"
RATCHET_PATH = pathlib.Path(__file__).resolve().parent.parent / "formal" / "firefox-golden-ratchet.json"


def _load_module():
    spec = importlib.util.spec_from_file_location("run_firefox_golden_oracle", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ORACLE = _load_module()


def _passing_fixture(download_sha: str | None = None) -> dict:
    digest = download_sha or hashlib.sha256(b"firefox-golden-sample").hexdigest()
    return {
        "provenance": {
            "linker_name": "ElyLD 0.1.0",
            "elyld_verified": True,
            "allocator_name": "ElyMalloc",
            "elymalloc_verified": True,
            "libelymalloc_mapped": True,
        },
        "scenarios": {
            "wayland-vulkan-webrender": {
                "wayland_connected": True,
                "webrender_backend": "vulkan",
                "software_fallback": False,
                "frames_presented": 120,
            },
            "media-pipewire-inhibit": {
                "video_codecs": ["h264", "av1"],
                "audio_codecs": ["opus"],
                "pipewire_active": True,
                "inhibit_active": True,
                "dropped_frames_bps": 10,
            },
            "tls-download-filechooser": {
                "tls_verified": True,
                "filechooser_portal_used": True,
                "expected_sha256": digest,
                "actual_sha256": digest,
            },
            "wasm-jit-sab-simd128": {
                "wasm_jit_wx": True,
                "shared_array_buffer_atomics": True,
                "simd128": True,
                "wx_violations": 0,
            },
            "xdg-portals-matrix": {
                "FileChooser": "implemented",
                "ScreenCast": "implemented",
                "OpenURI": "implemented",
                "Notification": "implemented",
                "Settings": "implemented",
                "Inhibit": "implemented",
                "Secret": "fail-closed",
            },
            "upstream-firefox-suites": {
                "xpcshell": {"passed": 100, "failed": 0, "skipped": 2},
                "mochitest": {"passed": 50, "failed": 1, "skipped": 0},
                "reftest": {"passed": 40, "failed": 0, "skipped": 1},
                "wpt": {"passed": 200, "failed": 4, "skipped": 5},
                "jit-test": {"passed": 300, "failed": 0, "skipped": 0},
            },
        },
    }


class TestFirefoxGoldenOracle(unittest.TestCase):
    def setUp(self) -> None:
        self.ratchet = ORACLE.read_json_safe(RATCHET_PATH)
        ORACLE.validate_ratchet(self.ratchet)

    def test_repo_ratchet_initial_floors_are_pending_live_zero(self) -> None:
        self.assertEqual(self.ratchet["status"], "PendingLive")
        self.assertEqual(self.ratchet["min_scenarios_passed"], 0)
        self.assertTrue(self.ratchet["require_elyld"])
        self.assertTrue(self.ratchet["require_elymalloc"])
        for suite in ORACLE.UPSTREAM_SUITES:
            self.assertEqual(self.ratchet["suites"][suite]["min_passed"], 0)
            self.assertEqual(self.ratchet["suites"][suite]["min_pass_rate_bps"], 0)

    def test_passing_fixture_and_real_sha256_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dl = pathlib.Path(tmp) / "download.bin"
            dl.write_bytes(b"verified-payload")
            expected = hashlib.sha256(b"verified-payload").hexdigest()
            fix = _passing_fixture(expected)
            fix["scenarios"]["tls-download-filechooser"]["actual_sha256"] = ""
            fix["scenarios"]["tls-download-filechooser"]["download_path"] = str(dl)
            report = ORACLE.evaluate_fixture(fix, self.ratchet)
            self.assertEqual(report["overall_status"], "pass")
            self.assertEqual(report["summary"]["passed"], 6)
            self.assertEqual(report["summary"]["failed"], 0)
            self.assertEqual(report["summary"]["pending"], 0)

    def test_provenance_rejects_fallback_linker_and_missing_elymalloc(self) -> None:
        fix = _passing_fixture()
        fix["provenance"]["linker_name"] = "GNU ld.lld 19"
        report = ORACLE.evaluate_fixture(fix, self.ratchet)
        self.assertEqual(report["overall_status"], "fail")
        self.assertFalse(report["provenance"]["elyld_ok"])

        fix2 = _passing_fixture()
        fix2["provenance"]["libelymalloc_mapped"] = False
        report2 = ORACLE.evaluate_fixture(fix2, self.ratchet)
        self.assertEqual(report2["overall_status"], "fail")
        self.assertFalse(report2["provenance"]["elymalloc_ok"])

    def test_scenario_failures_and_secret_portal_policy(self) -> None:
        fix = _passing_fixture()
        fix["scenarios"]["wayland-vulkan-webrender"]["software_fallback"] = True
        fix["scenarios"]["media-pipewire-inhibit"]["dropped_frames_bps"] = 999
        fix["scenarios"]["tls-download-filechooser"]["actual_sha256"] = "0" * 64
        fix["scenarios"]["wasm-jit-sab-simd128"]["wx_violations"] = 1
        fix["scenarios"]["xdg-portals-matrix"]["Secret"] = "stubbed"
        report = ORACLE.evaluate_fixture(fix, self.ratchet)
        self.assertEqual(report["overall_status"], "fail")
        failed = {s["id"] for s in report["scenarios"] if s["status"] == "fail"}
        self.assertEqual(
            failed,
            {
                "wayland-vulkan-webrender",
                "media-pipewire-inhibit",
                "tls-download-filechooser",
                "wasm-jit-sab-simd128",
                "xdg-portals-matrix",
            },
        )

    def test_monotonic_ratchet_upgrade_and_regression_block(self) -> None:
        fix = _passing_fixture()
        rep = ORACLE.evaluate_fixture(fix, self.ratchet)
        raised = ORACLE.compute_updated_ratchet(self.ratchet, rep)
        self.assertEqual(raised["status"], "Active")
        self.assertEqual(raised["min_scenarios_passed"], 6)
        self.assertEqual(raised["suites"]["xpcshell"]["min_passed"], 100)
        self.assertEqual(raised["suites"]["xpcshell"]["min_pass_rate_bps"], 10_000)

        regressed = _passing_fixture()
        regressed["scenarios"]["upstream-firefox-suites"]["xpcshell"]["passed"] = 90
        reg_report = ORACLE.evaluate_fixture(regressed, raised)
        self.assertEqual(reg_report["overall_status"], "fail")
        with self.assertRaises(ORACLE.OracleError):
            ORACLE.compute_updated_ratchet(raised, reg_report)

    def test_symlink_rejection_and_atomic_output_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            target = root / "real.json"
            target.write_text(json.dumps(_passing_fixture()), encoding="utf-8")
            link = root / "link.json"
            link.symlink_to(target)
            with self.assertRaises(ORACLE.OracleError):
                ORACLE.read_json_safe(link)
            out_link = root / "out_link.md"
            out_link.symlink_to(target)
            with self.assertRaises(ORACLE.OracleError):
                ORACLE.atomic_write_text(out_link, "blocked\n")

            out_md = root / "report.md"
            rc = ORACLE.main(
                [
                    "--ratchet-file",
                    str(RATCHET_PATH),
                    "--offline-fixture",
                    str(target),
                    "--format",
                    "markdown",
                    "--output",
                    str(out_md),
                ]
            )
            self.assertEqual(rc, 0)
            text = out_md.read_text(encoding="utf-8")
            self.assertIn("Overall status: `pass`", text)
            self.assertNotIn("\u2014", text)

    def test_dry_run_and_strict_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_json = pathlib.Path(tmp) / "dry.json"
            self.assertEqual(
                ORACLE.main(
                    [
                        "--ratchet-file",
                        str(RATCHET_PATH),
                        "--dry-run",
                        "--output",
                        str(out_json),
                    ]
                ),
                0,
            )
            payload = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(payload["overall_status"], "PendingLive")
            self.assertEqual(len(payload["scenarios"]), 6)
            self.assertEqual(
                ORACLE.main(
                    [
                        "--ratchet-file",
                        str(RATCHET_PATH),
                        "--dry-run",
                        "--strict",
                        "--output",
                        str(out_json),
                    ]
                ),
                2,
            )

    def test_missing_scenarios_report_pending_live(self) -> None:
        partial = _passing_fixture()
        del partial["scenarios"]["wasm-jit-sab-simd128"]
        report = ORACLE.evaluate_fixture(partial, self.ratchet)
        self.assertEqual(report["overall_status"], "PendingLive")
        self.assertEqual(report["summary"]["pending"], 1)

    def test_preflight_all_present(self) -> None:
        facts = {
            "reachable": True,
            "transport": "ssh",
            "dev_dri": {"exists": True, "is_dir": True, "entries": 2, "path": "/dev/dri"},
            "dev_snd": {"exists": True, "is_dir": True, "entries": 4, "path": "/dev/snd"},
            "sysctl_max_map_count": {"exists": True, "raw": "1048576", "path": "/proc/sys/vm/max_map_count"},
            "sysctl_inotify_max_user_watches": {
                "exists": True,
                "raw": "524288",
                "path": "/proc/sys/fs/inotify/max_user_watches",
            },
            "sys_pci_devices": {"exists": True, "is_dir": True, "entries": 8, "path": "/sys/bus/pci/devices"},
            "elyld_probe": {
                "present": True,
                "rc": 0,
                "timeout": False,
                "output": "ELYLD_PROBE_OK pid=42 sys=Elysia rel=7.4.0-elysia arch=x86_64 elymalloc=yes mi_version=3 preload_only=yes alloc_check=ok",
            },
            "firefox_bin": {"found": True, "path": "/run/current-system/sw/bin/firefox"},
            "firefox_elf_bindings": {
                "inspected": True,
                "has_elyld": True,
                "fallback_linkers": [],
                "has_elymalloc": True,
            },
            "pipewire_socket": {"found": True, "is_socket": True, "path": "/run/user/1000/pipewire-0"},
            "wayland_socket": {"found": True, "is_socket": True, "path": "/run/elysian-kwin/wayland-0"},
            "xdg_portal_socket": {"found": True, "is_socket": True, "path": "/run/elysian-xdg-portal/portal.sock"},
        }
        report = ORACLE.evaluate_preflight_facts(facts)
        self.assertEqual(report["overall_status"], "Present")
        self.assertEqual(report["summary"]["present"], 11)
        self.assertEqual(report["summary"]["missing"], 0)
        self.assertEqual(report["summary"]["pending_live"], 0)
        md = ORACLE.render_markdown(report)
        self.assertIn("Overall status: `Present`", md)
        self.assertNotIn("\u2014", md)

    def test_preflight_mi_version_zero_and_missing_gaps(self) -> None:
        facts = {
            "reachable": True,
            "transport": "local",
            "dev_dri": {"exists": False, "is_dir": False, "entries": 0},
            "dev_snd": {"exists": True, "is_dir": True, "entries": 0},
            "sysctl_max_map_count": {"exists": True, "raw": "65530"},
            "sysctl_inotify_max_user_watches": {"exists": False, "raw": ""},
            "sys_pci_devices": {"exists": True, "is_dir": True, "entries": 3},
            "elyld_probe": {
                "present": True,
                "rc": 0,
                "timeout": False,
                "output": "ELYLD_PROBE_OK pid=9 elymalloc=yes mi_version=0 preload_only=yes alloc_check=ok",
            },
            "firefox_bin": {"found": False, "path": ""},
            "firefox_elf_bindings": {"inspected": False, "error": "firefox binary not found"},
            "pipewire_socket": {"found": True, "is_socket": False, "path": "/run/pipewire-0"},
            "wayland_socket": {"found": False, "is_socket": False, "path": ""},
            "xdg_portal_socket": {"found": False, "is_socket": False, "path": ""},
        }
        report = ORACLE.evaluate_preflight_facts(facts)
        self.assertEqual(report["overall_status"], "Missing")
        by_id = {c["id"]: c for c in report["checks"]}
        self.assertEqual(by_id["elyld_probe"]["status"], "Missing")
        self.assertIn("mi_version=0", by_id["elyld_probe"]["detail"])
        self.assertEqual(by_id["dev_dri"]["status"], "Missing")
        self.assertEqual(by_id["dev_snd"]["status"], "Missing")
        self.assertEqual(by_id["sysctl_max_map_count"]["status"], "Present")
        self.assertEqual(by_id["sysctl_inotify_max_user_watches"]["status"], "Missing")
        self.assertEqual(by_id["firefox_bin"]["status"], "Missing")
        self.assertEqual(by_id["firefox_elf_bindings"]["status"], "PendingLive")
        self.assertEqual(by_id["pipewire_socket"]["status"], "Missing")

    def test_preflight_unreachable_reports_pending_live(self) -> None:
        report = ORACLE.evaluate_preflight_facts(
            {"reachable": False, "transport": "ssh", "reason": "connection refused"}
        )
        self.assertEqual(report["overall_status"], "PendingLive")
        self.assertEqual(report["summary"]["pending_live"], 11)
        self.assertEqual(report["summary"]["missing"], 0)
        self.assertEqual(report["summary"]["present"], 0)

    def test_preflight_parses_remote_output_and_cli_strict(self) -> None:
        sample = "\n".join(
            [
                "DIR:/dev/dri:1:2",
                "DIR:/dev/snd:1:3",
                "SYSCTL:/proc/sys/vm/max_map_count:1:1048576",
                "SYSCTL:/proc/sys/fs/inotify/max_user_watches:1:524288",
                "DIR:/sys/bus/pci/devices:1:6",
                "SOCK:wayland:1:1:/run/elysian-kwin/wayland-0",
                "SOCK:pipewire:1:1:/run/elysian-pipewire/pipewire-0",
                "SOCK:portal:0:0:",
                "PROBE_BIN:1:/usr/bin/elysia-elyld-probe",
                "PROBE_RC:0",
                "PROBE_OUT:ELYLD_PROBE_OK pid=12 elymalloc=yes mi_version=2 alloc_check=ok",
                "FF_BIN:1:/run/current-system/sw/bin/firefox",
                "FF_ELF:1",
                "FF_COMMENT:Linker: ElyLD 0.2.0",
                "FF_DYNAMIC:NEEDED [libelymalloc.so]",
            ]
        )
        facts = ORACLE.parse_remote_preflight_output(
            sample,
            ["/run/elysian-kwin/wayland-0"],
            ["/run/elysian-pipewire/pipewire-0"],
            ["/run/elysian-xdg-portal/portal.sock"],
        )
        report = ORACLE.evaluate_preflight_facts(facts)
        by_id = {c["id"]: c for c in report["checks"]}
        self.assertEqual(by_id["elyld_probe"]["status"], "Present")
        self.assertEqual(by_id["firefox_elf_bindings"]["status"], "Present")
        self.assertEqual(by_id["xdg_portal_socket"]["status"], "Missing")
        self.assertEqual(report["overall_status"], "Missing")

        with tempfile.TemporaryDirectory() as tmp:
            out_json = pathlib.Path(tmp) / "preflight.json"
            with mock.patch.object(
                ORACLE,
                "collect_ssh_preflight_facts",
                return_value=facts,
            ):
                rc = ORACLE.main(
                    [
                        "--ratchet-file",
                        str(RATCHET_PATH),
                        "--live-l1-preflight",
                        "--ssh-target",
                        "elysian@127.0.0.1",
                        "--strict",
                        "--output",
                        str(out_json),
                    ]
                )
            self.assertEqual(rc, 1)
            payload = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(payload["schema"], ORACLE.PREFLIGHT_SCHEMA)
            self.assertEqual(payload["summary"]["missing"], 1)

    def test_preflight_validates_ssh_target_and_paths(self) -> None:
        with self.assertRaises(ORACLE.OracleError):
            ORACLE._validate_ssh_target("-oProxyCommand=bad")
        with self.assertRaises(ORACLE.OracleError):
            ORACLE._validate_ssh_target("user@host;id")
        with self.assertRaises(ORACLE.OracleError):
            ORACLE._validate_probe_path("/run/../etc/passwd", "socket")
        with self.assertRaises(ORACLE.OracleError):
            ORACLE._validate_probe_path("relative/path", "socket")
        self.assertEqual(ORACLE._validate_ssh_target("elysian@127.0.0.1"), "elysian@127.0.0.1")

    def test_preflight_local_elf_binding_parser(self) -> None:
        shstrtab = b"\x00.comment\x00.dynstr\x00"
        comment = b"Linker: ElyLD 0.1.0\x00"
        dynstr = b"\x00libelymalloc.so\x00libc.so.6\x00"
        shstr_off = 64
        comment_off = shstr_off + len(shstrtab)
        dynstr_off = comment_off + len(comment)
        shoff = dynstr_off + len(dynstr)

        ehdr = bytearray(64)
        ehdr[0:16] = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
        struct.pack_into("<HHIQQQIHHHHHH", ehdr, 16, 3, 62, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 4, 1)

        def shdr(name_off: int, sh_type: int, off: int, size: int) -> bytes:
            return struct.pack("<IIQQQQIIQQ", name_off, sh_type, 0, 0, off, size, 0, 0, 1, 0)

        blob = (
            bytes(ehdr)
            + shstrtab
            + comment
            + dynstr
            + shdr(0, 0, 0, 0)
            + shdr(1, 3, shstr_off, len(shstrtab))
            + shdr(1, 1, comment_off, len(comment))
            + shdr(10, 3, dynstr_off, len(dynstr))
        )
        with tempfile.TemporaryDirectory() as tmp:
            elf_path = pathlib.Path(tmp) / "firefox"
            elf_path.write_bytes(blob)
            info = ORACLE._parse_elf_bindings_local(elf_path)
            self.assertTrue(info["inspected"])
            self.assertTrue(info["has_elyld"])
            self.assertTrue(info["has_elymalloc"])
            self.assertEqual(info["fallback_linkers"], [])


if __name__ == "__main__":
    unittest.main()
