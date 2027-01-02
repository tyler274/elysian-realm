#!/usr/bin/env python3
"""Offline unit tests for `.#elysian-assurance-gate` verdict aggregation."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest

import elysian_assurance_gate as gate

Oracle = gate.Oracle
TMR = Path(__file__).with_name("elysian_tmr_chaos.py")


def _script(td: Path, name: str, body: str) -> str:
    path = td / name
    path.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return str(path)


class AssuranceGateTests(unittest.TestCase):
    def run_gate(self, oracles, bins, *, has_kvm=True, has_v4=True, skip=()):
        return gate.run_gate(
            oracles,
            only=set(),
            skip=set(skip),
            timeout=30,
            has_kvm=has_kvm,
            has_v4=has_v4,
            resolve=lambda o: bins[o.name],
        )

    def test_all_pass_is_pass(self):
        with tempfile.TemporaryDirectory() as td:
            ok = _script(Path(td), "ok", "exit 0")
            oracles = [Oracle("a", "a", ()), Oracle("b", "b", (), kvm=False)]
            rep = self.run_gate(oracles, {"a": ok, "b": ok})
        self.assertEqual([r["verdict"] for r in rep["oracles"]], ["pass", "pass"])
        self.assertEqual(rep["overall"]["verdict"], "pass")
        self.assertEqual(gate.exit_code(rep["overall"]["verdict"]), 0)

    def test_one_failure_fails_overall(self):
        with tempfile.TemporaryDirectory() as td:
            ok = _script(Path(td), "ok", "exit 0")
            bad = _script(Path(td), "bad", "echo boom >&2; exit 1")
            oracles = [Oracle("a", "a", ()), Oracle("b", "b", ())]
            rep = self.run_gate(oracles, {"a": ok, "b": bad})
        self.assertEqual(rep["oracles"][1]["verdict"], "fail")
        self.assertEqual(rep["oracles"][1]["stderr_tail"], ["boom"])
        self.assertEqual(rep["overall"]["verdict"], "fail")
        self.assertEqual(gate.exit_code("fail"), 1)

    def test_no_kvm_skips_kvm_oracles_and_never_passes(self):
        with tempfile.TemporaryDirectory() as td:
            ok = _script(Path(td), "ok", "exit 0")
            oracles = [Oracle("host", "host", (), kvm=False), Oracle("vm", "vm", ())]
            rep = self.run_gate(oracles, {"host": ok, "vm": ok}, has_kvm=False)
        self.assertEqual([r["verdict"] for r in rep["oracles"]], ["pass", "skipped:no-kvm"])
        self.assertEqual(rep["overall"]["verdict"], "incomplete")
        self.assertEqual(rep["overall"]["counts"]["skipped"], 1)
        self.assertEqual(gate.exit_code("incomplete"), 2)

    def test_v4_and_excluded_skips(self):
        oracles = [Oracle("v4", "v4", (), x86_64_v4=True), Oracle("x", "x", ())]
        rep = self.run_gate(oracles, {}, has_v4=False, skip={"x"})
        self.assertEqual([r["verdict"] for r in rep["oracles"]], ["skipped:no-x86-64-v4", "skipped:excluded"])
        self.assertEqual(rep["overall"]["verdict"], "incomplete")

    def test_real_scaffold_reports_scaffold_not_pass(self):
        with tempfile.TemporaryDirectory() as td:
            tmr = _script(Path(td), "tmr", f'exec python3 -B "{TMR}" "$@"')
            oracles = [Oracle("tmr", "tmr", ("run", "--json"), kvm=False, scaffold=True)]
            rep = self.run_gate(oracles, {"tmr": tmr})
        self.assertEqual(rep["oracles"][0]["verdict"], "scaffold")
        self.assertIn("libkernel-ftmr", rep["oracles"][0]["detail"])
        self.assertEqual(rep["overall"]["verdict"], "incomplete")

    def test_scaffold_exit_2_without_blocked_report_fails(self):
        with tempfile.TemporaryDirectory() as td:
            liar = _script(Path(td), "liar", "echo '{\"status\": \"PASS\"}'; exit 2")
            oracles = [Oracle("s", "s", (), scaffold=True)]
            rep = self.run_gate(oracles, {"s": liar})
        self.assertEqual(rep["oracles"][0]["verdict"], "fail")

    def test_exit_2_from_live_oracle_fails(self):
        with tempfile.TemporaryDirectory() as td:
            blocked = _script(Path(td), "b", "echo '{\"status\": \"BLOCKED\"}'; exit 2")
            rep = self.run_gate([Oracle("live", "live", ())], {"live": blocked})
        self.assertEqual(rep["oracles"][0]["verdict"], "fail")

    def test_missing_binary_and_timeout_fail(self):
        with tempfile.TemporaryDirectory() as td:
            slow = _script(Path(td), "slow", "sleep 5")
            rep = gate.run_gate(
                [Oracle("missing", "m", ()), Oracle("slow", "s", ())],
                only=set(),
                skip=set(),
                timeout=0.5,
                has_kvm=True,
                has_v4=True,
                resolve=lambda o: {"missing": str(Path(td) / "nope"), "slow": slow}[o.name],
            )
        self.assertEqual([r["verdict"] for r in rep["oracles"]], ["fail", "fail"])
        self.assertIn("timed out", rep["oracles"][1]["detail"])

    def test_tmp_placeholder_is_substituted(self):
        with tempfile.TemporaryDirectory() as td:
            echo = _script(Path(td), "echo", 'test "$1" != "{tmp}"')
            rep = self.run_gate([Oracle("t", "t", ("{tmp}",), kvm=False)], {"t": echo})
        self.assertEqual(rep["oracles"][0]["verdict"], "pass")

    def test_kvm_probe_rejects_non_kvm_devices(self):
        self.assertFalse(gate.kvm_available("/dev/null"))
        self.assertFalse(gate.kvm_available("/nonexistent/kvm"))

    def test_empty_gate_is_not_pass(self):
        self.assertEqual(gate.overall([])["verdict"], "incomplete")

    def test_inventory_names_unique_and_env_matches_nix(self):
        names = [o.name for o in gate.ORACLES]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(gate.ORACLES[0].env, "ELYSIAN_ASSURANCE_TTD_CHECK_BIN")
        flake = (Path(__file__).parents[3] / "flake.nix").read_text(encoding="utf-8")
        # Every migrated Stage 1/Wave 17-21 oracle wired in elysian-realm/flake.nix is present.
        for app in (
            "elysian-realm",
            "elysian-cyrene-hw-oracle",
            "elysian-zts-runner",
            "elysian-zts-live",
            "elysian-net-oracle",
            "elysian-bpf-oracle",
            "elysian-browser-oracle",
            "elysian-asym-sched-oracle",
            "elysian-cuda-oracle",
            "elysian-gpu-vulkan-oracle",
            "elysian-zswap-bench",
            "elysian-secprofile-on-off-bench",
            "cyrene-stage1-preflight",
            "elysian-stage1-oracle",
        ):
            self.assertIn(f"{app} =", flake, app)

    def test_elysian_realm_oracles_are_host_only_and_wired(self):
        by_name = {o.name: o for o in gate.ORACLES}
        for name in ("elysian-realm-info", "elysian-realm-privilege-probe", "elysian-realm-sshd-dry-run"):
            oracle = by_name[name]
            self.assertEqual(oracle.app, "elysian-realm")
            self.assertEqual(oracle.env, "ELYSIAN_ASSURANCE_ELYSIAN_REALM_BIN")
            self.assertFalse(oracle.kvm)
            self.assertFalse(oracle.scaffold)

    def test_stage0_preflight_and_browser_oracle_are_wired(self):
        by_name = {o.name: o for o in gate.ORACLES}
        s0 = by_name["cyrene-stage0-preflight"]
        self.assertEqual(s0.env, "ELYSIAN_ASSURANCE_CYRENE_STAGE0_PREFLIGHT_BIN")
        self.assertFalse(s0.kvm)
        self.assertEqual(s0.json_artifact, "stage0-preflight.json")

        br = by_name["elysian-browser-oracle"]
        self.assertEqual(br.env, "ELYSIAN_ASSURANCE_BROWSER_ORACLE_BIN")
        self.assertFalse(br.kvm)
        self.assertEqual(br.json_artifact, "browser-oracle.json")

        verdict, _ = gate._classify_with_artifact(
            br,
            2,
            "",
            {
                "overall": {"verdict": "incomplete"},
                "stage2_exemptions": 0,
                "tiers": {"sandbox_probe": "pass"},
            },
        )
        self.assertEqual(verdict, "skipped:no-live-browsers")

        fail_verdict, _ = gate._classify_with_artifact(
            br,
            2,
            "",
            {
                "overall": {"verdict": "incomplete"},
                "stage2_exemptions": 1,
                "tiers": {"sandbox_probe": "pass"},
            },
        )
        self.assertEqual(fail_verdict, "fail")

    def test_zts_live_is_wired_and_validates_accounting(self):
        by_name = {o.name: o for o in gate.ORACLES}
        zl = by_name["elysian-zts-live"]
        self.assertEqual(zl.env, "ELYSIAN_ASSURANCE_ZTS_LIVE_BIN")
        self.assertFalse(zl.kvm)
        self.assertEqual(zl.json_artifact, "elysian-zts-live.json")

        verdict, detail = gate._classify_with_artifact(
            zl,
            2,
            "",
            {
                "schema": "elysian-zts-live/v1",
                "accounting_ok": True,
                "inventory": {"suite_count": 181, "total_ksh_tests": 1504},
                "overall": {"verdict": "incomplete"},
            },
        )
        self.assertEqual(verdict, "skipped:no-zts-guest")
        self.assertIn("181 suites / 1504 scripts", detail or "")

        bad_verdict, _ = gate._classify_with_artifact(
            zl,
            2,
            "",
            {
                "schema": "elysian-zts-live/v1",
                "accounting_ok": False,
                "inventory": {"suite_count": 181, "total_ksh_tests": 1504},
                "overall": {"verdict": "incomplete"},
            },
        )
        self.assertEqual(bad_verdict, "fail")

    def test_net_and_bpf_oracles_are_wired_and_honest(self):
        by_name = {o.name: o for o in gate.ORACLES}
        net = by_name["elysian-net-oracle"]
        self.assertEqual(net.env, "ELYSIAN_ASSURANCE_NET_ORACLE_BIN")
        self.assertFalse(net.kvm)
        self.assertEqual(net.json_artifact, "elysian-net-oracle.json")

        v_net, _ = gate._classify_with_artifact(
            net,
            2,
            "",
            {
                "schema": "elysian-net-oracle/v1",
                "accounting_ok": True,
                "overall": {"verdict": "incomplete"},
            },
        )
        self.assertEqual(v_net, "skipped:no-net-guest")
        v_net_bad, _ = gate._classify_with_artifact(
            net,
            2,
            "",
            {"schema": "elysian-net-oracle/v1", "accounting_ok": False, "overall": {"verdict": "incomplete"}},
        )
        self.assertEqual(v_net_bad, "fail")
        v_net_missing, _ = gate._classify_with_artifact(
            net,
            2,
            "",
            {"schema": "elysian-net-oracle/v1", "overall": {"verdict": "incomplete"}},
        )
        self.assertEqual(v_net_missing, "fail")

        bpf = by_name["elysian-bpf-oracle"]
        self.assertEqual(bpf.env, "ELYSIAN_ASSURANCE_BPF_ORACLE_BIN")
        self.assertFalse(bpf.kvm)
        self.assertEqual(bpf.json_artifact, "elysian-bpf-oracle.json")

        v_bpf_dry, _ = gate._classify_with_artifact(
            bpf,
            0,
            "",
            {"schema": "elysian-bpf-oracle-run/v1", "mode": "dry-run", "ratchet_ok": True},
        )
        self.assertEqual(v_bpf_dry, "skipped:no-bpf-guest")
        v_bpf_bad, _ = gate._classify_with_artifact(
            bpf,
            0,
            "",
            {"schema": "elysian-bpf-oracle-run/v1", "mode": "dry-run", "ratchet_ok": False},
        )
        self.assertEqual(v_bpf_bad, "fail")
        v_bpf_unknown_mode, _ = gate._classify_with_artifact(
            bpf,
            0,
            "",
            {"schema": "elysian-bpf-oracle-run/v1", "mode": "bogus", "ratchet_ok": True},
        )
        self.assertEqual(v_bpf_unknown_mode, "fail")
        v_bpf_live, _ = gate._classify_with_artifact(
            bpf,
            0,
            "",
            {"schema": "elysian-bpf-oracle-run/v1", "mode": "linux-oracle", "ratchet_ok": True},
        )
        self.assertEqual(v_bpf_live, "pass")

        self.assertNotIn("elysian-zswap-bench", gate.ABSENT)
        self.assertNotIn("elysian-secprofile-on-off-bench", gate.ABSENT)

    def test_zswap_bench_is_wired_and_fails_closed(self):
        by_name = {o.name: o for o in gate.ORACLES}
        zswap = by_name["elysian-zswap-bench"]
        self.assertFalse(zswap.kvm)
        self.assertEqual(zswap.json_artifact, "elysian-zswap-bench.json")
        self.assertEqual(zswap.env, "ELYSIAN_ASSURANCE_ZSWAP_BENCH_BIN")

        good = {
            "schema": "elysian-zswap-bench/v1",
            "mode": "host-probe",
            "metrics": {"corrupt_pages": 0, "samples_ms": [1.2, 1.5]},
            "overall": {"verdict": "pass", "exit_code": 0},
        }
        self.assertEqual(gate._classify_with_artifact(zswap, 0, "", good), ("pass", None))

        skip_dry = {
            "schema": "elysian-zswap-bench/v1",
            "mode": "dry-run",
            "metrics": None,
            "overall": {"verdict": "incomplete", "exit_code": 2},
        }
        v_skip, _ = gate._classify_with_artifact(zswap, 2, "", skip_dry)
        self.assertEqual(v_skip, "skipped:no-zswap-guest")

        skip_guest = dict(skip_dry, mode="guest-kernel")
        v_guest, _ = gate._classify_with_artifact(zswap, 2, "", skip_guest)
        self.assertEqual(v_guest, "skipped:no-zswap-guest")

        bad_cases = [
            (0, None),
            (0, {}),
            (0, dict(good, schema="wrong/v1")),
            (0, dict(good, mode="dry-run")),
            (0, dict(good, overall={"verdict": "pass", "exit_code": False})),
            (0, dict(good, overall={"verdict": "incomplete", "exit_code": 0})),
            (0, dict(good, metrics={"corrupt_pages": False, "samples_ms": [1.0]})),
            (0, dict(good, metrics={"corrupt_pages": 1, "samples_ms": [1.0]})),
            (0, dict(good, metrics={"corrupt_pages": 0, "samples_ms": []})),
            (0, dict(good, metrics={"corrupt_pages": 0, "samples_ms": [float("nan")]})),
            (0, dict(good, metrics={"corrupt_pages": 0, "samples_ms": [True]})),
            (2, dict(skip_dry, overall={"verdict": "incomplete", "exit_code": True})),
            (1, good),
        ]
        for rc, payload in bad_cases:
            verdict, _ = gate._classify_with_artifact(zswap, rc, "", payload)
            self.assertEqual(verdict, "fail", f"expected fail for rc={rc}, payload={payload!r}")

    def test_secprofile_bench_is_wired_and_fails_closed(self):
        by_name = {o.name: o for o in gate.ORACLES}
        sec = by_name["elysian-secprofile-on-off-bench"]
        self.assertFalse(sec.kvm)
        self.assertEqual(sec.json_artifact, "elysian-secprofile-on-off-bench.json")
        self.assertEqual(sec.env, "ELYSIAN_ASSURANCE_SECPROFILE_ON_OFF_BENCH_BIN")

        good = {
            "schema": "elysian-secprofile-on-off-bench/v1",
            "mode": "host-probe",
            "metrics": {
                "baseline_ms": 10.0,
                "hardened_ms": 11.5,
                "overhead_pct": 15.0,
                "max_overhead_pct": 100.0,
                "nnp_enabled": True,
            },
            "overall": {"verdict": "pass", "exit_code": 0},
        }
        self.assertEqual(gate._classify_with_artifact(sec, 0, "", good), ("pass", None))

        skip_guest = {
            "schema": "elysian-secprofile-on-off-bench/v1",
            "mode": "guest-kernel",
            "metrics": None,
            "overall": {"verdict": "incomplete", "exit_code": 2},
        }
        v_skip, _ = gate._classify_with_artifact(sec, 2, "", skip_guest)
        self.assertEqual(v_skip, "skipped:no-secprofile-guest")

        bad_cases = [
            (0, None),
            (0, {}),
            (0, dict(good, schema="wrong/v1")),
            (0, dict(good, mode="dry-run")),
            (0, dict(good, overall={"verdict": "pass", "exit_code": False})),
            (0, dict(good, metrics=dict(good["metrics"], nnp_enabled=1))),
            (0, dict(good, metrics=dict(good["metrics"], nnp_enabled=False))),
            (0, dict(good, metrics=dict(good["metrics"], baseline_ms=0.0))),
            (0, dict(good, metrics=dict(good["metrics"], hardened_ms=float("inf")))),
            (0, dict(good, metrics=dict(good["metrics"], overhead_pct=120.0))),
            (0, dict(good, metrics=dict(good["metrics"], max_overhead_pct=True))),
            (2, dict(skip_guest, mode="host-probe")),
            (1, good),
        ]
        for rc, payload in bad_cases:
            verdict, _ = gate._classify_with_artifact(sec, rc, "", payload)
            self.assertEqual(verdict, "fail", f"expected fail for rc={rc}, payload={payload!r}")

    def test_asym_sched_oracle_is_wired_and_fails_closed(self):
        by_name = {o.name: o for o in gate.ORACLES}
        asym = by_name["elysian-asym-sched-oracle"]
        self.assertEqual(asym.env, "ELYSIAN_ASSURANCE_ASYM_SCHED_ORACLE_BIN")
        self.assertFalse(asym.kvm)
        self.assertEqual(asym.json_artifact, "elysian-asym-sched-oracle.json")

        v_ok, detail = gate._classify_with_artifact(
            asym,
            2,
            "",
            {
                "schema": "elysian-asym-sched-oracle/v1",
                "accounting_ok": True,
                "inventory": {"topology_count": 6},
                "overall": {"verdict": "incomplete"},
            },
        )
        self.assertEqual(v_ok, "skipped:no-asym-sched-guest")
        self.assertIn("6 topologies", detail or "")

        v_missing, _ = gate._classify_with_artifact(
            asym,
            2,
            "",
            {"schema": "elysian-asym-sched-oracle/v1", "overall": {"verdict": "incomplete"}},
        )
        self.assertEqual(v_missing, "fail")

    def test_stage1_oracle_and_preflight_are_wired_and_fail_closed(self):
        by_name = {o.name: o for o in gate.ORACLES}
        s1 = by_name["elysian-stage1-oracle"]
        pf = by_name["cyrene-stage1-preflight"]
        self.assertEqual(s1.env, "ELYSIAN_ASSURANCE_STAGE1_ORACLE_BIN")
        self.assertEqual(pf.env, "ELYSIAN_ASSURANCE_CYRENE_STAGE1_PREFLIGHT_BIN")
        self.assertFalse(s1.kvm)
        self.assertFalse(pf.kvm)

        v_ok, detail = gate._classify_with_artifact(
            s1,
            2,
            "",
            {
                "schema": "elysian-stage1-oracle/v1",
                "accounting_ok": True,
                "inventory": {"stage_count": 6},
                "overall": {"verdict": "incomplete"},
            },
        )
        self.assertEqual(v_ok, "skipped:no-stage1-guest")
        self.assertIn("6 stages", detail or "")

        v_bad, _ = gate._classify_with_artifact(
            s1,
            2,
            "",
            {"schema": "elysian-stage1-oracle/v1", "overall": {"verdict": "incomplete"}},
        )
        self.assertEqual(v_bad, "fail")

        v_pf_partial, _ = gate._classify_with_artifact(
            pf,
            2,
            "",
            {
                "schema": "cyrene-stage1-preflight/v1",
                "read_only": True,
                "overall": {"verdict": "incomplete"},
            },
        )
        self.assertEqual(v_pf_partial, "skipped:partial-hardware")

        v_pf_bad, _ = gate._classify_with_artifact(
            pf,
            2,
            "",
            {
                "schema": "cyrene-stage1-preflight/v1",
                "read_only": False,
                "overall": {"verdict": "incomplete"},
            },
        )
        self.assertEqual(v_pf_bad, "fail")

    def test_cuda_and_gpu_vulkan_oracles_wired_and_fail_closed(self):
        by_name = {o.name: o for o in gate.ORACLES}

        cuda = by_name["elysian-cuda-oracle"]
        self.assertEqual(cuda.env, "ELYSIAN_ASSURANCE_CUDA_ORACLE_BIN")
        self.assertFalse(cuda.kvm)
        self.assertEqual(cuda.json_artifact, "elysian-cuda-oracle.json")
        v_cuda, d_cuda = gate._classify_with_artifact(
            cuda,
            2,
            "",
            {
                "schema": "elysian-cuda-oracle/v1",
                "accounting_ok": True,
                "inventory": {"suite_count": 6},
                "overall": {"verdict": "incomplete"},
            },
        )
        self.assertEqual(v_cuda, "skipped:no-cuda-guest")
        self.assertIn("6 suites", d_cuda or "")
        v_cuda_bad, _ = gate._classify_with_artifact(
            cuda,
            2,
            "",
            {"schema": "elysian-cuda-oracle/v1", "overall": {"verdict": "incomplete"}},
        )
        self.assertEqual(v_cuda_bad, "fail")

        vk = by_name["elysian-gpu-vulkan-oracle"]
        self.assertEqual(vk.env, "ELYSIAN_ASSURANCE_GPU_VULKAN_ORACLE_BIN")
        self.assertFalse(vk.kvm)
        self.assertEqual(vk.json_artifact, "elysian-gpu-vulkan-oracle.json")
        v_vk, d_vk = gate._classify_with_artifact(
            vk,
            2,
            "",
            {
                "schema": "elysian-gpu-vulkan-oracle/v1",
                "accounting_ok": True,
                "inventory": {"suite_count": 6},
                "overall": {"verdict": "incomplete"},
            },
        )
        self.assertEqual(v_vk, "skipped:no-gpu-vulkan-guest")
        self.assertIn("6 suites", d_vk or "")
        v_vk_bad, _ = gate._classify_with_artifact(
            vk,
            2,
            "",
            {"schema": "elysian-gpu-vulkan-oracle/v1", "overall": {"verdict": "incomplete"}},
        )
        self.assertEqual(v_vk_bad, "fail")

    def test_zts_runner_skips_without_elysia_zfs_cli_and_emits_artifact_when_set(self):
        by_name = {o.name: o for o in gate.ORACLES}
        oracle = by_name["elysian-zts-runner"]
        self.assertEqual(oracle.env, "ELYSIAN_ASSURANCE_ZTS_RUNNER_BIN")
        self.assertFalse(oracle.kvm)
        self.assertFalse(oracle.scaffold)
        self.assertEqual(oracle.requires_env, "ELYSIAN_ELYSIA_ZFS_CLI")

        old = dict(os.environ)
        os.environ.pop("ELYSIAN_ELYSIA_ZFS_CLI", None)
        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
                rc = gate.main(["--only", "elysian-zts-runner"])
        finally:
            os.environ.clear()
            os.environ.update(old)
        self.assertEqual(rc, 2)
        rep = json.loads(buf.getvalue())
        zts = next(r for r in rep["oracles"] if r["oracle"] == "elysian-zts-runner")
        self.assertEqual(zts["verdict"], "skipped:no-elysia-zfs-cli")

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            args_log = td_path / "args.txt"
            fake_zts = _script(
                td_path,
                "fake-zts",
                f"""
echo "$@" > "{args_log}"
out=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--json-out" ]; then out="$2"; shift 2; else shift; fi
done
cat <<'EOF' > "$out"
{{"schema_version":1,"openzfs_version":"2.4.5","inventory":{{"total_ksh_tests":10,"suite_count":2}},"summary":{{"passed":8,"failed":0,"skipped":1,"expected_gaps":1,"total":10}},"prioritized_gaps":[]}}
EOF
exit 0
""",
            )
            gate_out = td_path / "gate.json"
            old = dict(os.environ)
            os.environ["ELYSIAN_ASSURANCE_ZTS_RUNNER_BIN"] = fake_zts
            os.environ["ELYSIAN_ELYSIA_ZFS_CLI"] = "/tmp/elysia-zfs"
            try:
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    rc = gate.main(["--only", "elysian-zts-runner", "--out", str(gate_out)])
            finally:
                os.environ.clear()
                os.environ.update(old)
            self.assertEqual(rc, 2)
            self.assertIn("--elysia-zfs-cli /tmp/elysia-zfs", args_log.read_text(encoding="utf-8"))
            rep = json.loads(gate_out.read_text(encoding="utf-8"))
            zts = next(r for r in rep["oracles"] if r["oracle"] == "elysian-zts-runner")
            self.assertEqual(zts["verdict"], "pass")
            self.assertEqual(zts["artifact"]["openzfs_version"], "2.4.5")
            self.assertEqual(zts["artifact"]["summary"]["passed"], 8)
            self.assertTrue((td_path / "elysian-zts-runner.json").is_file())

    def test_list_cli(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = gate.main(["--list"])
        self.assertEqual(rc, 0)
        inv = json.loads(buf.getvalue())
        self.assertEqual(len(inv["oracles"]), len(gate.ORACLES))
        self.assertIn("elysian-compat-matrix", inv["absent"])

    def test_main_honours_env_override_and_exit_code(self):
        with tempfile.TemporaryDirectory() as td:
            bad = _script(Path(td), "bad", "exit 3")
            env = {gate.Oracle("x", "elysian-ttd-check", ()).env: bad}
            buf = io.StringIO()
            old = dict(os.environ)
            os.environ.update(env)
            try:
                with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
                    rc = gate.main(["--only", "elysian-ttd-check"])
            finally:
                os.environ.clear()
                os.environ.update(old)
        rep = json.loads(buf.getvalue())
        self.assertEqual(rc, 1)
        ttd = next(r for r in rep["oracles"] if r["oracle"] == "elysian-ttd-check")
        self.assertEqual((ttd["verdict"], ttd["rc"]), ("fail", 3))
        self.assertTrue(all(r["verdict"] == "skipped:excluded" for r in rep["oracles"] if r is not ttd))

    def test_hw_oracle_incomplete_without_elysia_kernel_and_emits_artifact(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            fake_hw = _script(
                td_path,
                "fake-hw",
                """
out=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--emit-json" ]; then out="$2"; shift 2; else shift; fi
done
mkdir -p "$(dirname "$out")"
cat <<'EOF' > "$out"
{"schema":"elysian-cyrene-hw-oracle/v1","tiers":{"static_source_matrix":"skipped:not-requested","emulated_qemu_q35":"pass","bare_metal_cyrene":"unverified"},"overall":{"verdict":"incomplete","counts":{"pass":0,"expected_gap":0,"fail":0},"total":31},"gaps":[]}
EOF
exit 2
""",
            )
            gate_out = td_path / "gate.json"
            old = dict(os.environ)
            os.environ.pop("ELYSIAN_ELYSIA_KERNEL_DIR", None)
            os.environ.pop("ELYSIAN_COMPARE_SYSFS", None)
            os.environ["ELYSIAN_ASSURANCE_CYRENE_HW_ORACLE_BIN"] = fake_hw
            buf = io.StringIO()
            try:
                with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
                    rc = gate.main(["--only", "elysian-cyrene-hw-oracle", "--out", str(gate_out)])
            finally:
                os.environ.clear()
                os.environ.update(old)
            self.assertEqual(rc, 2)
            rep = json.loads(gate_out.read_text(encoding="utf-8"))
            hw = next(r for r in rep["oracles"] if r["oracle"] == "elysian-cyrene-hw-oracle")
            self.assertEqual(hw["verdict"], "skipped:no-elysia")
            self.assertEqual(hw["artifact"]["name"], "cyrene-hw-oracle.json")
            self.assertTrue((td_path / "cyrene-hw-oracle.json").is_file())

    def test_hw_oracle_forwards_env_and_passes_when_complete(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            args_log = td_path / "args.txt"
            fake_hw = _script(
                td_path,
                "fake-hw-ok",
                f"""
echo "$@" > "{args_log}"
out=""
while [ $# -gt 0 ]; do
  if [ "$1" = "--emit-json" ]; then out="$2"; shift 2; else shift; fi
done
mkdir -p "$(dirname "$out")"
cat <<'EOF' > "$out"
{{"schema":"elysian-cyrene-hw-oracle/v1","tiers":{{"static_source_matrix":"pass","emulated_qemu_q35":"pass","bare_metal_cyrene":"pass"}},"overall":{{"verdict":"pass","counts":{{"pass":30,"expected_gap":1,"fail":0}},"total":31}},"gaps":[]}}
EOF
exit 0
""",
            )
            gate_out = td_path / "gate.json"
            old = dict(os.environ)
            os.environ["ELYSIAN_ASSURANCE_CYRENE_HW_ORACLE_BIN"] = fake_hw
            os.environ["ELYSIAN_ELYSIA_KERNEL_DIR"] = "/tmp/elysia-src"
            os.environ["ELYSIAN_ELYSIA_KERNEL_BIN"] = "/tmp/elysia-elf"
            os.environ["ELYSIAN_COMPARE_SYSFS"] = "/tmp/fake-sysfs"
            try:
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    rc = gate.main(["--only", "elysian-cyrene-hw-oracle", "--out", str(gate_out)])
            finally:
                os.environ.clear()
                os.environ.update(old)
            # Other oracles were skipped via --only, so overall gate is incomplete (exit 2) while hw passed.
            self.assertEqual(rc, 2)
            recorded = args_log.read_text(encoding="utf-8")
            self.assertIn("--check-matrix --elysia /tmp/elysia-src", recorded)
            self.assertIn("--qemu-boot-kernel /tmp/elysia-elf", recorded)
            self.assertIn("--compare-sysfs /tmp/fake-sysfs", recorded)
            rep = json.loads(gate_out.read_text(encoding="utf-8"))
            hw = next(r for r in rep["oracles"] if r["oracle"] == "elysian-cyrene-hw-oracle")
            self.assertEqual(hw["verdict"], "pass")
            self.assertEqual(hw["artifact"]["tiers"]["bare_metal_cyrene"], "pass")

    def test_hw_oracle_failure_fails_gate(self):
        with tempfile.TemporaryDirectory() as td:
            fake_hw = _script(Path(td), "fake-hw-fail", "exit 1")
            rep = self.run_gate(
                [next(o for o in gate.ORACLES if o.name == "elysian-cyrene-hw-oracle")],
                {"elysian-cyrene-hw-oracle": fake_hw},
            )
            self.assertEqual(rep["oracles"][0]["verdict"], "fail")
            self.assertEqual(rep["overall"]["verdict"], "fail")


    def test_wave23_24_migrated_oracles_wired_and_fail_closed(self):
        by_name = {o.name: o for o in gate.ORACLES}
        flake = (Path(__file__).parents[3] / "flake.nix").read_text(encoding="utf-8")
        plan_specs = (
            ("elysian-stage2-oracle", "elysian-stage2-oracle/v1", "skipped:no-stage2-guest"),
            ("elysian-oci-oracle", "elysian-oci-oracle/v1", "skipped:no-oci-runtime"),
            ("elysian-nested-virt-oracle", "elysian-nested-virt-oracle/v1", "skipped:no-nested-virt-guest"),
            ("elysian-eac-oracle", "elysian-eac-oracle/v1", "skipped:no-eac-guest"),
            ("elysian-libc-oracle", "elysian-libc-oracle/v1", "skipped:no-libc-guest"),
            ("elysian-hw-p16-gen2-oracle", "elysian-hw-p16-gen2-oracle/v1", "skipped:no-p16-gen2-hw"),
            ("elysian-hw-surface-arm64-oracle", "elysian-hw-surface-arm64-oracle/v1", "skipped:no-surface-arm64-hw"),
        )
        for name, schema, expected_skip in plan_specs:
            oracle = by_name[name]
            self.assertFalse(oracle.kvm, name)
            self.assertIn(name, flake, name)
            verdict, _ = gate._classify_with_artifact(
                oracle,
                2,
                "",
                {"schema": schema, "accounting_ok": True, "overall": {"verdict": "incomplete"}},
            )
            self.assertEqual(verdict, expected_skip, name)
            # Fail closed when accounting_ok is missing or False.
            bad_verdict, _ = gate._classify_with_artifact(
                oracle,
                2,
                "",
                {"schema": schema, "overall": {"verdict": "incomplete"}},
            )
            self.assertEqual(bad_verdict, "fail", name)

        iso = by_name["elysian-isolation-audit"]
        self.assertFalse(iso.kvm)
        self.assertIn("elysian-isolation-audit", flake)
        iso_ok = json.dumps(
            {"schema": "elysian-isolation-audit/v1", "accounting_ok": True, "verdict": "pass", "failed": 0}
        )
        self.assertEqual(gate._classify_with_artifact(iso, 0, iso_ok, None), ("pass", None))
        iso_bad = json.dumps(
            {"schema": "elysian-isolation-audit/v1", "accounting_ok": False, "verdict": "pass", "failed": 0}
        )
        self.assertEqual(gate._classify_with_artifact(iso, 0, iso_bad, None)[0], "fail")
        self.assertEqual(gate._classify_with_artifact(iso, 0, "not-json", None)[0], "fail")

    def test_wave26_32_harnesses_wired_and_fail_closed(self):
        by_name = {o.name: o for o in gate.ORACLES}
        flake = (Path(__file__).parents[3] / "flake.nix").read_text(encoding="utf-8")
        expected = (
            "elysian-cyrene-vm-e2e-soak",
            "elysia-installer-ux-vm",
            "elysian-cuda-p2p-oracle",
            "elysian-stage4-bench",
            "elysian-thinkpad-p16-oracle",
            "elysian-rpool-dualboot-gate",
            "elysian-cyrene-bootnext-preflight",
            "elysian-zfs-torture",
            "elysian-scratch-hw-torture",
        )
        for name in expected:
            oracle = by_name[name]
            self.assertFalse(oracle.kvm, name)
            self.assertIn(name, flake, name)

        # cyrene-vm-e2e-soak: incomplete ok, host write fails closed.
        soak = by_name["elysian-cyrene-vm-e2e-soak"]
        self.assertEqual(
            gate._classify_with_artifact(
                soak,
                2,
                "",
                {
                    "schema": "elysian-cyrene-vm-e2e-soak/v1",
                    "accounting_ok": True,
                    "read_only_host": True,
                    "host_devices_touched": [],
                    "secrets_read": False,
                    "overall": {"verdict": "incomplete"},
                },
            )[0],
            "skipped:hardware-required",
        )
        self.assertEqual(
            gate._classify_with_artifact(
                soak,
                2,
                "",
                {
                    "schema": "elysian-cyrene-vm-e2e-soak/v1",
                    "accounting_ok": True,
                    "read_only_host": False,
                    "host_devices_touched": [],
                    "secrets_read": False,
                    "overall": {"verdict": "incomplete"},
                },
            )[0],
            "fail",
        )

        # installer-ux-vm: qemu-cmd reports honest skipped:hardware-required.
        ux = by_name["elysia-installer-ux-vm"]
        self.assertEqual(
            gate._classify_with_artifact(ux, 0, json.dumps({"status": "skipped:no-vm-image"}), None)[0],
            "skipped:hardware-required",
        )
        self.assertEqual(gate._classify_with_artifact(ux, 0, json.dumps({"status": "ok"}), None)[0], "fail")

        # cuda-p2p-oracle: rejects bool writes_performed and non-zero writes.
        p2p = by_name["elysian-cuda-p2p-oracle"]
        self.assertEqual(
            gate._classify_with_artifact(
                p2p,
                2,
                "",
                {
                    "schema": "elysian-cuda-p2p-oracle/v1",
                    "accounting_ok": True,
                    "read_only": True,
                    "writes_performed": 0,
                    "overall": {"verdict": "incomplete"},
                },
            )[0],
            "skipped:hardware-required",
        )
        self.assertEqual(
            gate._classify_with_artifact(
                p2p,
                2,
                "",
                {
                    "schema": "elysian-cuda-p2p-oracle/v1",
                    "accounting_ok": True,
                    "read_only": True,
                    "writes_performed": False,
                    "overall": {"verdict": "incomplete"},
                },
            )[0],
            "fail",
        )

        # stage4-bench: uses schema_version and all_budgets_ok.
        s4 = by_name["elysian-stage4-bench"]
        self.assertEqual(
            gate._classify_with_artifact(
                s4,
                2,
                "",
                {
                    "schema_version": "elysian-stage4-bench/v1",
                    "all_budgets_ok": True,
                    "reason": "skipped:hardware-required",
                },
            )[0],
            "skipped:hardware-required",
        )
        self.assertEqual(
            gate._classify_with_artifact(
                s4,
                2,
                "",
                {
                    "schema_version": "elysian-stage4-bench/v1",
                    "all_budgets_ok": False,
                    "reason": "skipped:hardware-required",
                },
            )[0],
            "fail",
        )

        # thinkpad-p16-oracle & rpool-dualboot-gate.
        tp16 = by_name["elysian-thinkpad-p16-oracle"]
        self.assertEqual(
            gate._classify_with_artifact(
                tp16,
                2,
                "",
                {
                    "schema": "elysian-thinkpad-p16-oracle/v1",
                    "accounting_ok": True,
                    "read_only": True,
                    "overall": {"verdict": "incomplete"},
                },
            )[0],
            "skipped:hardware-required",
        )
        db = by_name["elysian-rpool-dualboot-gate"]
        db_plan = {
            "schema": "elysian-rpool-dualboot-gate/v1",
            "accounting_ok": True,
            "read_only": True,
            "nvram_modified": False,
            "secrets_read": False,
            "writes_performed": 0,
            "dualboot_authorized": False,
            "overall": "skipped",
        }
        self.assertEqual(
            gate._classify_with_artifact(db, 2, "", db_plan)[0],
            "skipped:hardware-required",
        )
        self.assertEqual(
            gate._classify_with_artifact(db, 2, "", dict(db_plan, dualboot_authorized=True))[0],
            "fail",
        )
        self.assertEqual(
            gate._classify_with_artifact(db, 2, "", dict(db_plan, nvram_modified=True))[0],
            "fail",
        )

        # cyrene-bootnext-preflight: pass only with all read-only invariants.
        bn = by_name["elysian-cyrene-bootnext-preflight"]
        bn_ok = {
            "schema": "elysian-cyrene-bootnext-preflight/v1",
            "accounting_ok": True,
            "read_only": True,
            "nvram_mutated": False,
            "primary_esp_untouched": True,
            "writes_performed": 0,
            "failed": 0,
            "overall": {"verdict": "pass"},
        }
        self.assertEqual(gate._classify_with_artifact(bn, 0, json.dumps(bn_ok), None)[0], "pass")
        bn_bad = dict(bn_ok, nvram_mutated=True)
        self.assertEqual(gate._classify_with_artifact(bn, 0, json.dumps(bn_bad), None)[0], "fail")

        # zfs-torture: rc=0 with overall.verdict=incomplete MUST NOT report pass.
        zt = by_name["elysian-zfs-torture"]
        zt_inc = {
            "schema": "elysian-zfs-torture/v1",
            "accounting_ok": True,
            "passed": 7,
            "total": 8,
            "failed": 0,
            "skipped": 1,
            "overall": {"verdict": "incomplete"},
        }
        self.assertEqual(
            gate._classify_with_artifact(zt, 0, json.dumps(zt_inc), None)[0],
            "skipped:hardware-required",
        )
        zt_fail = dict(zt_inc, failed=1)
        self.assertEqual(gate._classify_with_artifact(zt, 0, json.dumps(zt_fail), None)[0], "fail")

        # scratch-hw-torture: synthetic-fixture self-test reports skipped:hardware-required.
        sc = by_name["elysian-scratch-hw-torture"]
        self.assertEqual(
            gate._classify_with_artifact(
                sc,
                0,
                "",
                {
                    "schema": "elysian-scratch-hw-torture/v1",
                    "dry_run": True,
                    "writes_performed": 0,
                    "ok": True,
                    "argv_errors": [],
                    "scope": "synthetic-fixture",
                },
            )[0],
            "skipped:hardware-required",
        )
        self.assertEqual(
            gate._classify_with_artifact(
                sc,
                0,
                "",
                {
                    "schema": "elysian-scratch-hw-torture/v1",
                    "dry_run": False,
                    "writes_performed": 0,
                    "ok": True,
                    "argv_errors": [],
                    "scope": "synthetic-fixture",
                },
            )[0],
            "fail",
        )

    def test_markdown_renderer_and_missing_bringup_summary(self):
        rep = gate.run_gate(
            [],
            only=set(),
            skip=set(),
            timeout=10,
            has_kvm=False,
            has_v4=False,
            resolve=lambda o: o.app,
            include_bringup_summary=True,
        )
        self.assertEqual(rep["oracles"][0]["oracle"], "elysian-cyrene-live-bringup")
        self.assertEqual(rep["oracles"][0]["verdict"], "skipped:hardware-required")
        self.assertEqual(rep["overall"]["verdict"], "incomplete")
        md = gate.render_markdown(rep)
        self.assertIn("# Elysian Assurance Gate Report", md)
        self.assertIn("`elysian-cyrene-live-bringup`", md)
        self.assertIn("`skipped:hardware-required`", md)

        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "missing.json"
            bad_rep = gate.run_gate(
                [],
                only=set(),
                skip=set(),
                timeout=10,
                has_kvm=False,
                has_v4=False,
                resolve=lambda o: o.app,
                bringup_summary=missing,
            )
            self.assertEqual(bad_rep["oracles"][0]["verdict"], "fail")
            self.assertEqual(bad_rep["overall"]["verdict"], "fail")

    def test_rc0_missing_or_invalid_artifact_fails_closed(self):
        by_name = {o.name: o for o in gate.ORACLES}
        cases = (
            ("elysian-stage1-oracle", "elysian-stage1-oracle/v1", "accounting_ok"),
            ("elysian-stage2-oracle", "elysian-stage2-oracle/v1", "accounting_ok"),
            ("elysian-oci-oracle", "elysian-oci-oracle/v1", "accounting_ok"),
            ("elysian-nested-virt-oracle", "elysian-nested-virt-oracle/v1", "accounting_ok"),
            ("elysian-eac-oracle", "elysian-eac-oracle/v1", "accounting_ok"),
            ("elysian-libc-oracle", "elysian-libc-oracle/v1", "accounting_ok"),
            ("elysian-hw-p16-gen2-oracle", "elysian-hw-p16-gen2-oracle/v1", "accounting_ok"),
            ("elysian-hw-surface-arm64-oracle", "elysian-hw-surface-arm64-oracle/v1", "accounting_ok"),
            ("cyrene-stage1-preflight", "cyrene-stage1-preflight/v1", "read_only"),
            ("elysian-asym-sched-oracle", "elysian-asym-sched-oracle/v1", "accounting_ok"),
            ("elysian-cuda-oracle", "elysian-cuda-oracle/v1", "accounting_ok"),
            ("elysian-gpu-vulkan-oracle", "elysian-gpu-vulkan-oracle/v1", "accounting_ok"),
            ("elysian-net-oracle", "elysian-net-oracle/v1", "accounting_ok"),
            ("elysian-zts-live", "elysian-zts-live/v1", "accounting_ok"),
        )
        for name, schema, flag in cases:
            oracle = by_name[name]
            self.assertEqual(gate._classify_with_artifact(oracle, 0, "", None)[0], "fail", name)
            self.assertEqual(
                gate._classify_with_artifact(
                    oracle,
                    0,
                    "",
                    {"schema": schema, flag: True, "overall": {"verdict": "incomplete"}},
                )[0],
                "fail",
                name,
            )
            self.assertEqual(
                gate._classify_with_artifact(
                    oracle,
                    0,
                    "",
                    {"schema": schema, flag: True, "overall": {"verdict": "pass"}},
                ),
                ("pass", None),
                name,
            )

        br = by_name["elysian-browser-oracle"]
        self.assertEqual(gate._classify_with_artifact(br, 0, "", None)[0], "fail")
        self.assertEqual(
            gate._classify_with_artifact(
                br,
                2,
                "",
                {"overall": {"verdict": "incomplete"}, "stage2_exemptions": False, "tiers": {"sandbox_probe": "pass"}},
            )[0],
            "fail",
        )
        self.assertEqual(
            gate._classify_with_artifact(
                br,
                0,
                "",
                {"overall": {"verdict": "pass"}, "stage2_exemptions": 0},
            ),
            ("pass", None),
        )

        hw = by_name["elysian-cyrene-hw-oracle"]
        self.assertEqual(gate._classify_with_artifact(hw, 0, "", None)[0], "fail")
        self.assertEqual(
            gate._classify_with_artifact(
                hw,
                0,
                "",
                {"schema": "elysian-cyrene-hw-oracle/v1", "overall": {"verdict": "incomplete"}},
            )[0],
            "fail",
        )

    def test_timeout_validation_unknown_verdict_and_markdown_escaping(self):
        parser = gate.build_parser()
        for bad in ("0", "-5", "nan", "inf"):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parser.parse_args(["--timeout", bad])
        self.assertEqual(parser.parse_args(["--timeout", "12.5"]).timeout, 12.5)

        with self.assertRaises(ValueError):
            gate.overall([{"verdict": "mystery"}])

        md = gate.render_markdown(
            {
                "overall": {"verdict": "fail", "counts": {"fail": 1}, "total": 1},
                "host": {"kvm": False, "x86_64_v4": False},
                "oracles": [
                    {
                        "oracle": "a`b|c\r\nd",
                        "verdict": "fail`x\n",
                        "rc": 1,
                        "duration_s": 0.1,
                        "detail": "line1\r\nline2|col",
                    }
                ],
            }
        )
        self.assertIn("| `ab\\|c  d` | `failx ` | 1 | 0.1 | line1  line2\\|col |", md)


if __name__ == "__main__":
    unittest.main()
