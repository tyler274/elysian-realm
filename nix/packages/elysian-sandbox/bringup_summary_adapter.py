#!/usr/bin/env python3
"""Strict schema validator and assurance-gate ingestion adapter for
`cyrene-vm-e2e-soak` (`elysian-cyrene-live-bringup/v1`, DAB-697 / DAB-457).

Pure-stdlib, fail-closed, and decoupled from `elysian_assurance_gate.py` so the
unified gate can ingest live KVM soak evidence directly without importing the
QEMU orchestrator.
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import re
import sys
from typing import Any

LIVE_BRINGUP_SCHEMA = "elysian-cyrene-live-bringup/v1"
GUEST_PROBE_SCHEMA = "elysian-guest-hw-probe/v1"
ORACLE_NAME = "cyrene-vm-e2e-soak"
MAX_SUMMARY_BYTES = 16 * 1024 * 1024
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

REQUIRED_PHASES: tuple[str, ...] = (
    "phase1_liveusb_boot",
    "phase2_encrypted_zfs_install",
    "phase3_iso_eject_cold_reboot",
    "phase4_guest_hw_probe",
    "phase5_anticlobber_and_cleanup",
)

EXPECTED_PROBES: tuple[str, ...] = (
    "zfs_rpool_health",
    "zfs_datasets_mounted",
    "nvme_pcie_enum",
    "gpu_drm_virtio",
    "usb_xhci_hid",
    "audio_hda",
    "tpm2_pcr_read",
    "network_loopback",
    "sandbox_userns_check",
)

VALID_PROBE_STATUSES = ("pass", "fail", "skipped")


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_nonneg_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
        and float(value) >= 0.0
    )


def _is_sha256_hex(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA256_RE.match(value))


def _validate_probe_report(report: Any, prefix: str) -> list[str]:
    errors: list[str] = []
    if not isinstance(report, dict):
        return [f"{prefix}: probe_report must be an object"]
    if report.get("schema") != GUEST_PROBE_SCHEMA:
        errors.append(f"{prefix}: expected schema {GUEST_PROBE_SCHEMA!r}")
    if report.get("accounting_ok") is not True:
        errors.append(f"{prefix}: accounting_ok must be strictly true")
    probes = report.get("probes")
    if not isinstance(probes, list):
        errors.append(f"{prefix}: probes must be a list")
        return errors

    names: list[str] = []
    passed = failed = skipped = 0
    for idx, probe in enumerate(probes):
        if not isinstance(probe, dict):
            errors.append(f"{prefix}.probes[{idx}]: must be an object")
            continue
        name = probe.get("name")
        if isinstance(name, str):
            names.append(name)
        else:
            errors.append(f"{prefix}.probes[{idx}].name: must be a string")
        status = probe.get("status")
        if status not in VALID_PROBE_STATUSES:
            errors.append(f"{prefix}.probes[{idx}].status: invalid value {status!r}")
        elif status == "pass":
            passed += 1
        elif status == "fail":
            failed += 1
        else:
            skipped += 1
            detail = probe.get("detail")
            if not isinstance(detail, str) or not detail.startswith("skipped:"):
                errors.append(f"{prefix}.probes[{idx}]: skipped detail must start with 'skipped:'")

    if tuple(names) != EXPECTED_PROBES:
        errors.append(f"{prefix}: probe names must match EXPECTED_PROBES in exact order")

    counts = report.get("counts")
    if not isinstance(counts, dict):
        errors.append(f"{prefix}.counts: must be an object")
    else:
        for key, expected in (("pass", passed), ("fail", failed), ("skip", skipped), ("total", len(probes))):
            val = counts.get(key)
            if not _is_strict_int(val) or val != expected:
                errors.append(f"{prefix}.counts.{key}: got {val!r}, expected {expected}")

    overall = report.get("overall")
    if not isinstance(overall, dict):
        errors.append(f"{prefix}.overall: must be an object")
    else:
        exp_verdict = "fail" if failed > 0 else ("incomplete" if skipped > 0 else "pass")
        exp_rc = 1 if failed > 0 else (2 if skipped > 0 else 0)
        if overall.get("verdict") != exp_verdict:
            errors.append(f"{prefix}.overall.verdict: got {overall.get('verdict')!r}, expected {exp_verdict!r}")
        rc = overall.get("exit_code")
        if not _is_strict_int(rc) or rc != exp_rc:
            errors.append(f"{prefix}.overall.exit_code: got {rc!r}, expected {exp_rc}")
    return errors


def _validate_screenshot(shot: Any, prefix: str, *, require_non_blank: bool) -> list[str]:
    errors: list[str] = []
    if not isinstance(shot, dict):
        return [f"{prefix}: screenshot entry must be an object"]
    for dim in ("width", "height", "bytes"):
        val = shot.get(dim)
        if not _is_strict_int(val) or val <= 0:
            errors.append(f"{prefix}.{dim}: must be a positive integer")
    if not isinstance(shot.get("png"), str) or not shot["png"].strip():
        errors.append(f"{prefix}.png: must be a non-empty string")
    if not _is_sha256_hex(shot.get("sha256")):
        errors.append(f"{prefix}.sha256: must be 64-char lowercase hex SHA-256")
    non_blank = shot.get("non_blank")
    if not isinstance(non_blank, bool):
        errors.append(f"{prefix}.non_blank: must be a bool")
    elif require_non_blank and not non_blank:
        errors.append(f"{prefix}.non_blank: passing cycle screenshot must be non-blank")
    return errors


def validate_live_bringup_summary(payload: Any) -> list[str]:
    """Strictly validate an `elysian-cyrene-live-bringup/v1` summary object."""
    errors: list[str] = []
    if not isinstance(payload, dict):
        return ["summary root must be a JSON object"]

    if payload.get("schema") != LIVE_BRINGUP_SCHEMA:
        errors.append(f"invalid schema: expected {LIVE_BRINGUP_SCHEMA!r}")
    if payload.get("read_only_host") is not True:
        errors.append("read_only_host must be strictly true")
    touched = payload.get("host_devices_touched")
    if not isinstance(touched, list) or len(touched) != 0:
        errors.append("host_devices_touched must be an empty list")
    if not isinstance(payload.get("iommu_enabled"), bool):
        errors.append("iommu_enabled must be a bool")

    decoy0 = payload.get("decoy_agents_sha256_initial")
    if not _is_sha256_hex(decoy0):
        errors.append("decoy_agents_sha256_initial must be 64-char lowercase hex SHA-256")

    total_cycles = payload.get("total_cycles")
    passed_cycles = payload.get("passed_cycles")
    if not _is_strict_int(total_cycles) or total_cycles < 1:
        errors.append("total_cycles must be an integer >= 1")
    if not _is_strict_int(passed_cycles) or passed_cycles < 0:
        errors.append("passed_cycles must be an integer >= 0")

    cycles = payload.get("cycles")
    if not isinstance(cycles, list):
        errors.append("cycles must be a list")
        return errors
    if _is_strict_int(total_cycles) and len(cycles) != total_cycles:
        errors.append(f"cycles length mismatch: got {len(cycles)}, expected {total_cycles}")

    counted_passed = 0
    for idx, cycle in enumerate(cycles):
        prefix = f"cycles[{idx}]"
        if not isinstance(cycle, dict):
            errors.append(f"{prefix}: must be an object")
            continue
        cnum = cycle.get("cycle")
        if not _is_strict_int(cnum) or cnum != idx + 1:
            errors.append(f"{prefix}.cycle: got {cnum!r}, expected {idx + 1}")
        cstatus = cycle.get("status")
        if cstatus not in ("pass", "fail"):
            errors.append(f"{prefix}.status: invalid value {cstatus!r}")
        if not _is_nonneg_number(cycle.get("duration_ms")):
            errors.append(f"{prefix}.duration_ms: must be a finite non-negative number")

        phases = cycle.get("phases")
        if not isinstance(phases, dict):
            errors.append(f"{prefix}.phases: must be an object")
            continue

        all_phases_pass = True
        for pname in REQUIRED_PHASES:
            pobj = phases.get(pname)
            if not isinstance(pobj, dict):
                errors.append(f"{prefix}.phases.{pname}: missing or non-object")
                all_phases_pass = False
                continue
            pstatus = pobj.get("status")
            if pstatus not in ("pass", "fail"):
                errors.append(f"{prefix}.phases.{pname}.status: invalid value {pstatus!r}")
                all_phases_pass = False
            elif pstatus != "pass":
                all_phases_pass = False
            if not _is_nonneg_number(pobj.get("duration_ms")):
                errors.append(f"{prefix}.phases.{pname}.duration_ms: must be finite non-negative number")

        p4 = phases.get("phase4_guest_hw_probe")
        if isinstance(p4, dict):
            pr = p4.get("probe_report")
            errors.extend(_validate_probe_report(pr, f"{prefix}.phases.phase4_guest_hw_probe.probe_report"))
            if isinstance(pr, dict) and isinstance(pr.get("overall"), dict):
                exp_p4 = "pass" if pr["overall"].get("verdict") == "pass" else "fail"
                if p4.get("status") != exp_p4:
                    errors.append(f"{prefix}.phases.phase4_guest_hw_probe.status: got {p4.get('status')!r}, expected {exp_p4!r}")

        p5 = phases.get("phase5_anticlobber_and_cleanup")
        if isinstance(p5, dict):
            before = p5.get("decoy_sha256_before")
            after = p5.get("decoy_sha256_after")
            ok_flag = p5.get("anti_clobber_ok")
            if not _is_sha256_hex(before) or not _is_sha256_hex(after):
                errors.append(f"{prefix}.phases.phase5_anticlobber_and_cleanup: decoy hashes must be 64-char hex SHA-256")
            else:
                if _is_sha256_hex(decoy0) and before != decoy0:
                    errors.append(f"{prefix}.phases.phase5_anticlobber_and_cleanup.decoy_sha256_before: mismatch vs initial")
                exp_ac = before == after
                if ok_flag is not exp_ac:
                    errors.append(f"{prefix}.phases.phase5_anticlobber_and_cleanup.anti_clobber_ok: got {ok_flag!r}, expected {exp_ac!r}")
                exp_p5 = "pass" if exp_ac else "fail"
                if p5.get("status") != exp_p5:
                    errors.append(f"{prefix}.phases.phase5_anticlobber_and_cleanup.status: got {p5.get('status')!r}, expected {exp_p5!r}")

        shots = cycle.get("screenshots")
        if not isinstance(shots, dict):
            errors.append(f"{prefix}.screenshots: must be an object")
        else:
            for skey in ("live_usb", "installed_boot"):
                if skey not in shots:
                    if cstatus == "pass":
                        errors.append(f"{prefix}.screenshots.{skey}: missing on passing cycle")
                    continue
                errors.extend(_validate_screenshot(shots[skey], f"{prefix}.screenshots.{skey}", require_non_blank=(cstatus == "pass")))

        if cstatus in ("pass", "fail"):
            exp_cstatus = "pass" if all_phases_pass else "fail"
            if cstatus != exp_cstatus:
                errors.append(f"{prefix}.status: got {cstatus!r}, expected {exp_cstatus!r} from phases")
            if cstatus == "pass":
                counted_passed += 1

    if _is_strict_int(passed_cycles) and passed_cycles != counted_passed:
        errors.append(f"passed_cycles mismatch: got {passed_cycles}, expected {counted_passed}")

    overall = payload.get("overall")
    if not isinstance(overall, dict):
        errors.append("overall must be an object")
    elif _is_strict_int(total_cycles) and _is_strict_int(passed_cycles):
        all_ok = passed_cycles == total_cycles and total_cycles >= 1
        exp_verdict = "pass" if all_ok else "fail"
        exp_rc = 0 if all_ok else 1
        if overall.get("verdict") != exp_verdict:
            errors.append(f"overall.verdict mismatch: got {overall.get('verdict')!r}, expected {exp_verdict!r}")
        rc = overall.get("exit_code")
        if not _is_strict_int(rc) or rc != exp_rc:
            errors.append(f"overall.exit_code mismatch: got {rc!r}, expected {exp_rc}")

    return errors


def _extract_iommu_groups(payload: dict[str, Any]) -> int | None:
    counts: list[int] = []
    for cycle in payload.get("cycles", []):
        pr = cycle.get("phases", {}).get("phase4_guest_hw_probe", {}).get("probe_report", {})
        for probe in pr.get("probes", []):
            if probe.get("name") == "nvme_pcie_enum":
                val = probe.get("data", {}).get("iommu_group_count")
                if _is_strict_int(val):
                    counts.append(val)
    return min(counts) if counts else None


def ingest_live_bringup_summary(
    path: str | Path,
    *,
    oracle_name: str = ORACLE_NAME,
    missing_as_skipped: bool = False,
) -> dict[str, Any]:
    """Read, validate, and normalize a `cyrene-vm-e2e-soak` `summary.json` for `elysian-assurance-gate`."""
    p = Path(path)
    if not p.is_file():
        if missing_as_skipped:
            return {
                "oracle": oracle_name,
                "verdict": "skipped:hardware-required",
                "rc": None,
                "detail": f"live bring-up summary not supplied (hardware/KVM run required): {p}",
                "artifact": {"name": p.name, "path": str(p), "errors": []},
            }
        return {
            "oracle": oracle_name,
            "verdict": "fail",
            "rc": 1,
            "detail": f"missing live bring-up summary: {p}",
            "artifact": {"name": p.name, "path": str(p), "errors": ["file missing"]},
        }
    size = p.stat().st_size
    if size <= 0 or size > MAX_SUMMARY_BYTES:
        return {
            "oracle": oracle_name,
            "verdict": "fail",
            "rc": 1,
            "detail": f"summary size out of bounds ({size} bytes): {p}",
            "artifact": {"name": p.name, "path": str(p), "errors": ["size out of bounds"]},
        }
    try:
        payload = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return {
            "oracle": oracle_name,
            "verdict": "fail",
            "rc": 1,
            "detail": f"invalid JSON in {p}: {exc}",
            "artifact": {"name": p.name, "path": str(p), "errors": [str(exc)]},
        }

    errors = validate_live_bringup_summary(payload)
    if errors:
        return {
            "oracle": oracle_name,
            "verdict": "fail",
            "rc": 1,
            "detail": f"schema validation failed ({len(errors)} error(s)): {errors[0]}",
            "artifact": {
                "name": p.name,
                "schema": payload.get("schema") if isinstance(payload, dict) else None,
                "path": str(p),
                "errors": errors,
            },
        }

    cycles = payload["cycles"]
    probes_per_cycle = [
        f"{c['phases']['phase4_guest_hw_probe']['probe_report']['counts']['pass']}/"
        f"{c['phases']['phase4_guest_hw_probe']['probe_report']['counts']['total']}"
        for c in cycles
    ]
    cycle_durations_s = [round(float(c["duration_ms"]) / 1000.0, 1) for c in cycles]
    anti_clobber_ok = all(
        c["phases"]["phase5_anticlobber_and_cleanup"]["anti_clobber_ok"] for c in cycles
    )
    screenshots = []
    for c in cycles:
        for skey, sinfo in sorted(c.get("screenshots", {}).items()):
            screenshots.append(
                {
                    "cycle": c["cycle"],
                    "kind": skey,
                    "png": Path(sinfo["png"]).name,
                    "width": sinfo["width"],
                    "height": sinfo["height"],
                    "bytes": sinfo["bytes"],
                    "sha256": sinfo["sha256"],
                    "non_blank": sinfo["non_blank"],
                }
            )
    verdict = payload["overall"]["verdict"]
    rc = payload["overall"]["exit_code"]
    iommu_groups = _extract_iommu_groups(payload)
    detail = (
        f"{payload['passed_cycles']}/{payload['total_cycles']} cycles passed, "
        f"anti_clobber_ok={anti_clobber_ok}, iommu_groups={iommu_groups}"
    )
    return {
        "oracle": oracle_name,
        "verdict": verdict,
        "rc": rc,
        "detail": detail,
        "artifact": {
            "name": p.name,
            "schema": payload["schema"],
            "path": str(p),
            "passed_cycles": payload["passed_cycles"],
            "total_cycles": payload["total_cycles"],
            "iommu_enabled": payload["iommu_enabled"],
            "iommu_group_count": iommu_groups,
            "decoy_agents_sha256": payload["decoy_agents_sha256_initial"],
            "anti_clobber_ok": anti_clobber_ok,
            "read_only_host": payload["read_only_host"],
            "host_devices_touched": payload["host_devices_touched"],
            "probes_per_cycle": probes_per_cycle,
            "cycle_durations_s": cycle_durations_s,
            "screenshots": screenshots,
            "overall": payload["overall"],
            "errors": [],
        },
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--summary", required=True, help="Path to cyrene-vm-e2e-soak summary.json")
    ap.add_argument(
        "--missing-as-skipped",
        action="store_true",
        help="Emit skipped:hardware-required (exit 2) when summary.json is absent",
    )
    args = ap.parse_args(argv)
    result = ingest_live_bringup_summary(args.summary, missing_as_skipped=args.missing_as_skipped)
    print(json.dumps(result, indent=2))
    if result["verdict"] == "pass":
        return 0
    if result["verdict"].startswith("skipped:"):
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
