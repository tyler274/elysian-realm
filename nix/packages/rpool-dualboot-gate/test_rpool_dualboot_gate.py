"""Offline unit tests for elysian_rpool_dualboot_gate (DAB-684, Refs #41, #42)."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import elysian_rpool_dualboot_gate as gate


def _sha(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _valid_manifest() -> dict[str, object]:
    return {
        "nixos_default_boot": True,
        "bootnext_only": True,
        "use_sprout_default": False,
        "rpool_readonly": True,
        "rpool_sectors_written_delta": 0,
        "rpool_active_features": list(gate.RPOOL_19_FEATURES),
        "agents_active_features": list(gate.AGENTS_18_FEATURES),
        "nvram_snapshot_sha256": _sha("nvram-backup"),
    }


def _valid_cert(tier: str, features: tuple[str, ...], *, simulated: bool = False) -> dict[str, object]:
    return {
        "schema": gate.CERT_SCHEMA_VERSION,
        "tier": tier,
        "status": "pass",
        "dry_run": False,
        "simulated": simulated,
        "writes_performed": 0,
        "active_features": list(features),
        "evidence_sha256": _sha(f"cert:{tier}"),
    }


class DualBootGateTests(unittest.TestCase):
    def test_full_valid_evidence_authorizes_dualboot_readonly(self) -> None:
        report = gate.evaluate_dualboot_gate(
            _valid_manifest(),
            tier_d_cert=_valid_cert("tier-d-scratch-soak", gate.RPOOL_19_FEATURES),
            tier_c_cert=_valid_cert("tier-c-agents-ro", gate.AGENTS_18_FEATURES),
            zpool_reader=lambda _args: "pool 'rpool' is healthy\n",
        )
        ok, errs = gate.validate_report(report, gate.REQUIRED_GATE_IDS, is_dualboot=True)
        self.assertTrue(ok, errs)
        self.assertEqual(report["overall"], "pass")
        self.assertTrue(report["dualboot_authorized"])
        self.assertTrue(report["read_only"])
        self.assertEqual(report["writes_performed"], 0)
        self.assertFalse(report["nvram_modified"])

    def test_nixos_fallback_bootnext_and_sprout_invariants_fail_closed(self) -> None:
        for field, bad_val, expected_id in (
            ("nixos_default_boot", False, "nixos-default-boot"),
            ("bootnext_only", False, "bootnext-only-mode"),
            ("use_sprout_default", True, "use-sprout-default-false"),
            ("rpool_readonly", False, "rpool-readonly-mount"),
            ("rpool_sectors_written_delta", 8, "rpool-sectors-written-zero"),
        ):
            manifest = _valid_manifest()
            manifest[field] = bad_val
            report = gate.evaluate_dualboot_gate(
                manifest,
                tier_d_cert=_valid_cert("tier-d-scratch-soak", gate.RPOOL_19_FEATURES),
                tier_c_cert=_valid_cert("tier-c-agents-ro", gate.AGENTS_18_FEATURES),
            )
            self.assertEqual(report["overall"], "fail", field)
            self.assertFalse(report["dualboot_authorized"], field)
            statuses = {g["id"]: g["status"] for g in report["gates"]}
            self.assertEqual(statuses[expected_id], "fail")

    def test_missing_zpool_binary_fails_closed(self) -> None:
        with mock.patch("shutil.which", return_value=None):
            with self.assertRaisesRegex(RuntimeError, "zpool-binary-missing"):
                gate.default_zpool_reader(("status", "-x", "rpool"))

    def test_zpool_mutating_subcommand_refused(self) -> None:
        with mock.patch("shutil.which", return_value="/usr/bin/zpool"):
            with self.assertRaisesRegex(RuntimeError, "zpool-subcommand-refused"):
                gate.default_zpool_reader(("destroy", "rpool"))

    def test_zpool_feature_parity_enforces_exact_18_and_19(self) -> None:
        self.assertEqual(len(gate.AGENTS_18_FEATURES), 18)
        self.assertEqual(len(gate.RPOOL_19_FEATURES), 19)
        self.assertEqual(gate.RPOOL_19_FEATURES[-1], "large_dnode")
        self.assertIn("block_cloning_endian", gate.AGENTS_18_FEATURES)

        manifest = _valid_manifest()
        manifest["rpool_active_features"] = list(gate.AGENTS_18_FEATURES)  # missing large_dnode
        report = gate.evaluate_dualboot_gate(
            manifest,
            tier_d_cert=_valid_cert("tier-d-scratch-soak", gate.RPOOL_19_FEATURES),
            tier_c_cert=_valid_cert("tier-c-agents-ro", gate.AGENTS_18_FEATURES),
        )
        statuses = {g["id"]: g["status"] for g in report["gates"]}
        self.assertEqual(statuses["rpool-zpool-features-19"], "fail")
        self.assertFalse(report["dualboot_authorized"])

    def test_certs_reject_missing_dryrun_simulated_and_nonzero_writes(self) -> None:
        manifest = _valid_manifest()
        missing = gate.evaluate_dualboot_gate(manifest, tier_d_cert=None, tier_c_cert=None)
        self.assertEqual(missing["overall"], "skipped")
        self.assertFalse(missing["dualboot_authorized"])

        dry_d = _valid_cert("tier-d-scratch-soak", gate.RPOOL_19_FEATURES)
        dry_d["dry_run"] = True
        dirty_c = _valid_cert("tier-c-agents-ro", gate.AGENTS_18_FEATURES)
        dirty_c["writes_performed"] = 1
        rep = gate.evaluate_dualboot_gate(manifest, tier_d_cert=dry_d, tier_c_cert=dirty_c)
        statuses = {g["id"]: g["status"] for g in rep["gates"]}
        self.assertEqual(statuses["tier-d-scratch-soak-cert"], "fail")
        self.assertEqual(statuses["tier-c-agents-ro-cert"], "fail")
        self.assertFalse(rep["dualboot_authorized"])

        sim_d = _valid_cert("tier-d-scratch-soak", gate.RPOOL_19_FEATURES, simulated=True)
        sim_c = _valid_cert("tier-c-agents-ro", gate.AGENTS_18_FEATURES, simulated=True)
        refused = gate.evaluate_dualboot_gate(
            manifest, tier_d_cert=sim_d, tier_c_cert=sim_c, allow_simulated=False
        )
        self.assertEqual(refused["overall"], "fail")
        self.assertFalse(refused["dualboot_authorized"])

    def test_symlink_and_forbidden_path_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            link_sbctl = os.path.join(td, "link-sbctl")
            os.symlink("/var/lib/sbctl/keys/db.key", link_sbctl)
            with self.assertRaisesRegex(ValueError, "symlink-refused"):
                gate.assert_safe_read_path(link_sbctl)
            with self.assertRaisesRegex(ValueError, "forbidden-host-path"):
                gate.assert_safe_read_path(link_sbctl, refuse_symlink=False)
            with self.assertRaisesRegex(ValueError, "forbidden-host-path"):
                gate.assert_safe_write_path("/boot/efi/evil.json")
            with self.assertRaisesRegex(ValueError, "forbidden-host-path"):
                gate.assert_safe_write_path("/dev/nvme0n1")
            with self.assertRaisesRegex(ValueError, "forbidden-secret-path"):
                gate.assert_safe_read_path(os.path.join(td, "private.key"))
            # Sibling prefix outside /boot must NOT false-match.
            sibling = Path(td) / "bootstrapping" / "report.json"
            self.assertEqual(
                gate.assert_safe_write_path(str(sibling)),
                Path(os.path.realpath(str(sibling))),
            )

    def test_validate_report_rejects_malformed_and_inconsistent_reports(self) -> None:
        ok, errs = gate.validate_report("not-a-map", gate.REQUIRED_GATE_IDS)
        self.assertFalse(ok)
        self.assertIn("report-must-be-object", errs)

        bad = gate.evaluate_dualboot_gate(None, tier_d_cert=None, tier_c_cert=None)
        bad["gates"][0]["id"] = "unknown-gate"
        bad["overall"] = "pass"
        bad["dualboot_authorized"] = True
        ok2, errs2 = gate.validate_report(bad, gate.REQUIRED_GATE_IDS, is_dualboot=True)
        self.assertFalse(ok2)
        self.assertTrue(any("gate-id-mismatch" in e for e in errs2))
        self.assertIn("dualboot-authorized-requires-overall-pass", errs2)

    def test_check_virt_parity_svm_nested_and_checklists(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cpuinfo = Path(td) / "cpuinfo"
            cpuinfo.write_text("processor\t: 0\nflags\t\t: fpu vme svm npt\n", encoding="utf-8")
            nested = Path(td) / "nested"
            nested.write_text("Y\n", encoding="utf-8")
            hv = {k: True for k in gate.HYPERV_REQUIRED_FEATURES}
            svm = {k: True for k in gate.SVM_REQUIRED_FEATURES}
            kvm_fake = Path(td) / "kvm"
            kvm_fake.write_text("", encoding="utf-8")

            report = gate.check_virt_parity(
                kvm_path=str(kvm_fake),
                cpuinfo_path=str(cpuinfo),
                kvm_amd_nested_path=str(nested),
                kvm_intel_nested_path=str(Path(td) / "missing"),
                hyperv_checklist=hv,
                svm_checklist=svm,
            )
            ok, errs = gate.validate_report(report, gate.REQUIRED_VIRT_IDS)
            self.assertTrue(ok, errs)
            self.assertEqual(report["overall"], "pass")
            self.assertFalse(report["vm_launched"])

    def test_degraded_zpool_status_and_bool_writes_fail_closed(self) -> None:
        # OpenZFS `zpool status -x rpool` exits 0 even when DEGRADED/FAULTED.
        report = gate.evaluate_dualboot_gate(
            _valid_manifest(),
            tier_d_cert=_valid_cert("tier-d-scratch-soak", gate.RPOOL_19_FEATURES),
            tier_c_cert=_valid_cert("tier-c-agents-ro", gate.AGENTS_18_FEATURES),
            zpool_reader=lambda _args: "  pool: rpool\n state: DEGRADED\n",
        )
        self.assertEqual(report["overall"], "fail")
        self.assertFalse(report["dualboot_authorized"])
        statuses = {g["id"]: g["status"] for g in report["gates"]}
        self.assertEqual(statuses["rpool-zpool-features-19"], "fail")
        self.assertEqual(statuses["agents-zpool-features-18"], "fail")

        # Bool `False` must never be accepted as integer `0` for `writes_performed`.
        bool_c = _valid_cert("tier-c-agents-ro", gate.AGENTS_18_FEATURES)
        bool_c["writes_performed"] = False
        ok_c, detail_c = gate.validate_certificate(
            bool_c,
            expected_tier="tier-c-agents-ro",
            expected_features=gate.AGENTS_18_FEATURES,
            require_zero_writes=True,
            allow_simulated=False,
        )
        self.assertFalse(ok_c)
        self.assertIn("nonzero-or-nonint-writes", detail_c)

        bad_rep = gate.evaluate_dualboot_gate(None, tier_d_cert=None, tier_c_cert=None)
        bad_rep["writes_performed"] = False
        bad_rep["nvram_modified"] = True
        bad_rep["secrets_read"] = True
        ok_r, errs_r = gate.validate_report(bad_rep, gate.REQUIRED_GATE_IDS, is_dualboot=True)
        self.assertFalse(ok_r)
        self.assertIn("writes_performed-must-be-zero", errs_r)
        self.assertIn("nvram_modified-must-be-false", errs_r)
        self.assertIn("secrets_read-must-be-false", errs_r)

    def test_whitespace_nested_amd_falls_through_to_intel(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cpuinfo = Path(td) / "cpuinfo"
            cpuinfo.write_text("flags\t: fpu vmx\n", encoding="utf-8")
            amd = Path(td) / "amd_nested"
            amd.write_text("   \n", encoding="utf-8")
            intel = Path(td) / "intel_nested"
            intel.write_text("Y\n", encoding="utf-8")
            rep = gate.check_virt_parity(
                kvm_path=str(Path(td) / "missing_kvm"),
                cpuinfo_path=str(cpuinfo),
                kvm_amd_nested_path=str(amd),
                kvm_intel_nested_path=str(intel),
            )
            nested_gate = next(g for g in rep["gates"] if g["id"] == "nested-virt-enabled")
            self.assertEqual(nested_gate["status"], "pass")
            self.assertEqual(nested_gate["detail"], "kvm_intel:nested=Y")

    def test_cli_plan_self_test_and_evaluate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_plan = Path(td) / "plan.json"
            rc_plan = gate.main(["plan", "--out", str(out_plan)])
            self.assertEqual(rc_plan, 2)
            parsed_plan = json.loads(out_plan.read_text(encoding="utf-8"))
            self.assertEqual(parsed_plan["overall"], "skipped")
            self.assertFalse(parsed_plan["dualboot_authorized"])

            out_self = Path(td) / "self.json"
            rc_self = gate.main(["self-test", "--out", str(out_self)])
            self.assertEqual(rc_self, 0)
            self.assertTrue(json.loads(out_self.read_text(encoding="utf-8"))["ok"])

            man_p = Path(td) / "manifest.json"
            d_p = Path(td) / "tier_d.json"
            c_p = Path(td) / "tier_c.json"
            out_eval = Path(td) / "eval.json"
            man_p.write_text(json.dumps(_valid_manifest()), encoding="utf-8")
            d_p.write_text(
                json.dumps(_valid_cert("tier-d-scratch-soak", gate.RPOOL_19_FEATURES)),
                encoding="utf-8",
            )
            c_p.write_text(
                json.dumps(_valid_cert("tier-c-agents-ro", gate.AGENTS_18_FEATURES)),
                encoding="utf-8",
            )
            rc_eval = gate.main(
                [
                    "evaluate",
                    "--manifest",
                    str(man_p),
                    "--tier-d-cert",
                    str(d_p),
                    "--tier-c-cert",
                    str(c_p),
                    "--out",
                    str(out_eval),
                ]
            )
            self.assertEqual(rc_eval, 0)
            self.assertTrue(json.loads(out_eval.read_text(encoding="utf-8"))["dualboot_authorized"])


if __name__ == "__main__":
    unittest.main()
