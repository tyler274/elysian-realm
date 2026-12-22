#!/usr/bin/env python3
"""Strictly read-only Cyrene Stage 4a `--bootnext` preflight & rollback verifier.

Schema: elysian-cyrene-bootnext-preflight/v1 (DAB-638 / Refs #41).

Safety invariants:
- Strictly read-only: never mutates `hosts/cyrene/default.nix`, primary ESP
  (`/boot`, `/efi`), `rpool`, `agents`, `/var/lib/sbctl`, or live UEFI NVRAM.
- Never executes `efibootmgr` with any mutating flag (`--bootnext`, `--create`,
  `--delete`, `--bootorder`, `--inactive`, `--active`, etc.).
- Never logs or emits raw hardware serials, UUIDs, WWNs, or key material.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA = "elysian-cyrene-bootnext-preflight/v1"

PLAN_STAGES: tuple[str, ...] = (
    "preflight_safety_invariants",
    "secondary_esp_target_guard",
    "bootnext_operator_plan",
    "trial_boot_healthy_path",
    "trial_boot_auto_rollback_path",
    "refusal_primary_esp_and_host_config",
    "refusal_nvram_mutation_and_leaks",
)

FORBIDDEN_TARGET_PREFIXES: tuple[str, ...] = (
    "/dev/nvme",
    "/dev/sd",
    "/dev/hd",
    "/dev/vd",
    "/dev/zd",
    "/dev/disk",
    "/dev/zfs",
    "/var/lib/sbctl",
    "/etc/secureboot",
    "/boot",
    "/efi",
    "/sys/firmware/efi/efivars",
    "/proc",
    "/sys",
)

FORBIDDEN_EFIBOOTMGR_FLAGS: tuple[str, ...] = (
    "-n",
    "--bootnext",
    "-N",
    "--delete-bootnext",
    "-c",
    "--create",
    "-C",
    "--create-only",
    "-b",
    "-B",
    "--delete-bootnum",
    "-o",
    "--bootorder",
    "-O",
    "--delete-bootorder",
    "-a",
    "--active",
    "-A",
    "--inactive",
    "-t",
    "--timeout",
    "-T",
    "--delete-timeout",
    "-m",
    "--mirror",
)

UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
WWN_RE = re.compile(r"\beui\.[0-9a-fA-F]{16,}\b", re.IGNORECASE)
PRIV_KEY_RE = re.compile(r"BEGIN [A-Z0-9 ]*PRIVATE KEY")
SERIAL_HINT_RE = re.compile(r"\bnvme-[A-Za-z0-9._-]{8,}\b")


class SafetyError(ValueError):
    """Raised when a preflight check or caller input violates fail-closed rules."""


@dataclass(frozen=True)
class PreflightState:
    """Sanitized non-identifying state snapshot for Stage 4a simulation."""

    lanzaboote_entry_present: bool
    use_sprout_default: bool
    secondary_esp_distinct: bool
    rpool_snapshot_taken: bool
    nvram_snapshot_taken: bool
    primary_esp_untouched: bool
    secure_boot_enabled: bool
    boot_next_boot_num_placeholder: str = "<SECONDARY_BOOT_NUM>"


def contains_unredacted_identifier(text: str) -> bool:
    """Detect raw UUIDs, EUI WWNs, NVMe serial paths, or private-key headers."""
    return bool(
        UUID_RE.search(text)
        or WWN_RE.search(text)
        or PRIV_KEY_RE.search(text)
        or SERIAL_HINT_RE.search(text)
    )


def validate_secondary_target(raw_path: str) -> Path:
    """Reject relative, traversal, device, primary-ESP, PKI, or host-config paths."""
    if not raw_path or any(ch in raw_path for ch in ("\x00", "\r", "\n")):
        raise SafetyError("refuse:invalid-path")
    if not raw_path.startswith("/"):
        raise SafetyError("refuse:relative-path")
    parts = Path(raw_path).parts
    if ".." in parts:
        raise SafetyError("refuse:traversal-path")
    normalized = os.path.normpath(raw_path)
    resolved = os.path.realpath(normalized)
    for candidate in (normalized, resolved):
        if candidate.endswith("hosts/cyrene/default.nix") or "/hosts/cyrene/default.nix" in candidate:
            raise SafetyError("refuse:host-config-protected")
        for prefix in FORBIDDEN_TARGET_PREFIXES:
            if candidate == prefix or candidate.startswith(prefix + "/"):
                if prefix in ("/boot", "/efi"):
                    raise SafetyError("refuse:primary-esp-protected")
                raise SafetyError(f"refuse:protected-path:{prefix}")
            if prefix in ("/dev/nvme", "/dev/sd", "/dev/hd", "/dev/vd", "/dev/zd") and candidate.startswith(prefix):
                raise SafetyError(f"refuse:protected-path:{prefix}")
    return Path(normalized)


def validate_readonly_efibootmgr_args(args: list[str]) -> None:
    """Allow only strictly read-only `efibootmgr` invocations (no args or `-v`)."""
    for arg in args:
        if arg in FORBIDDEN_EFIBOOTMGR_FLAGS or any(
            arg.startswith(flag + "=") for flag in FORBIDDEN_EFIBOOTMGR_FLAGS if flag.startswith("--")
        ):
            raise SafetyError("refuse:nvram-mutation-forbidden")
        if arg not in ("-v", "--verbose", "-q", "--quiet"):
            raise SafetyError("refuse:efibootmgr-arg-not-allowlisted")


def build_operator_bootnext_plan(state: PreflightState) -> dict[str, Any]:
    """Emit an inert Stage 4a operator plan (never executes commands)."""
    if not state.lanzaboote_entry_present:
        raise SafetyError("refuse:missing-lanzaboote-fallback")
    if state.use_sprout_default:
        raise SafetyError("refuse:use-sprout-must-remain-false")
    if not state.secondary_esp_distinct:
        raise SafetyError("refuse:primary-esp-protected")
    if not state.rpool_snapshot_taken:
        raise SafetyError("refuse:missing-rpool-snapshot")
    if not state.nvram_snapshot_taken:
        raise SafetyError("refuse:missing-nvram-snapshot")
    if not state.primary_esp_untouched:
        raise SafetyError("refuse:primary-esp-protected")
    placeholder = state.boot_next_boot_num_placeholder
    if not placeholder.startswith("<") or not placeholder.endswith(">"):
        raise SafetyError("refuse:non-placeholder-bootnum")
    if contains_unredacted_identifier(placeholder):
        raise SafetyError("refuse:unredacted-identifier")
    return {
        "executed": False,
        "operator_gated": True,
        "nvram_mutated": False,
        "steps": [
            "sudo zfs snapshot rpool/nixos/root@pre-stage4a-trial",
            "efibootmgr > ~/pre-stage4a-efibootmgr.txt",
            "zpool status -x rpool",
            f"sudo efibootmgr --bootnext {placeholder}",
            "# On power-cycle/reset, UEFI clears one-shot BootNext and boots primary Lanzaboote.",
        ],
    }


def simulate_trial_boot(
    state: PreflightState,
    *,
    secondary_healthy: bool,
    boot_id_advanced: bool,
    sentinel_present: bool,
) -> dict[str, Any]:
    """Deterministic Stage 4a one-shot `BootNext` + automatic NixOS rollback model."""
    _ = build_operator_bootnext_plan(state)
    # UEFI clears one-shot BootNext before handing control to the secondary kernel.
    bootnext_after_boot = None
    if secondary_healthy and boot_id_advanced and sentinel_present:
        return {
            "active_boot_target": "secondary-trial-ok",
            "bootnext_after_boot": bootnext_after_boot,
            "auto_rollback_triggered": False,
            "primary_lanzaboote_intact": True,
            "rpool_mutated": False,
            "nvram_mutated": False,
        }
    # Any hang, failed health check, or missing sentinel triggers power-cycle -> primary Lanzaboote.
    return {
        "active_boot_target": "primary-lanzaboote",
        "bootnext_after_boot": bootnext_after_boot,
        "auto_rollback_triggered": True,
        "primary_lanzaboote_intact": True,
        "rpool_mutated": False,
        "nvram_mutated": False,
    }


def probe_host_readonly() -> dict[str, Any]:
    """Collect strictly non-identifying, read-only host readiness booleans."""
    efi_present = Path("/sys/firmware/efi").is_dir()
    efivars_dir = Path("/sys/firmware/efi/efivars")
    secure_boot_enabled: bool | None = None
    if efivars_dir.is_dir():
        try:
            sb_files = [p for p in efivars_dir.iterdir() if p.name.startswith("SecureBoot-")]
            if sb_files:
                raw = sb_files[0].read_bytes()
                if len(raw) >= 5:
                    secure_boot_enabled = raw[4] == 1
        except OSError:
            secure_boot_enabled = None

    tpm2_present = Path("/dev/tpm0").exists() or Path("/dev/tpmrm0").exists()
    efibootmgr_bin = shutil.which("efibootmgr")
    boot_entry_count: int | None = None
    has_boot_order: bool | None = None
    has_boot_next: bool | None = None
    if efibootmgr_bin is not None:
        try:
            validate_readonly_efibootmgr_args([])
            proc = subprocess.run(
                [efibootmgr_bin],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if proc.returncode == 0:
                lines = proc.stdout.splitlines()
                boot_entry_count = sum(1 for ln in lines if re.match(r"^Boot[0-9A-Fa-f]{4}\*?\s", ln))
                has_boot_order = any(ln.startswith("BootOrder:") for ln in lines)
                has_boot_next = any(ln.startswith("BootNext:") for ln in lines)
        except (OSError, subprocess.TimeoutExpired, SafetyError):
            boot_entry_count = None

    # Check read-only metadata only; never open private key files under /var/lib/sbctl/keys.
    sbctl_dir_present = Path("/var/lib/sbctl").is_dir()
    use_sprout_checked = False
    zpool_bin_present = shutil.which("zpool") is not None

    payload: dict[str, Any] = {
        "schema": SCHEMA,
        "mode": "probe-host",
        "read_only": True,
        "nvram_mutated": False,
        "primary_esp_untouched": True,
        "writes_performed": 0,
        "secrets_read": False,
        "serials_emitted": False,
        "efi_present": efi_present,
        "secure_boot_enabled": secure_boot_enabled,
        "tpm2_present": tpm2_present,
        "sbctl_dir_present": sbctl_dir_present,
        "efibootmgr_present": efibootmgr_bin is not None,
        "boot_entry_count": boot_entry_count,
        "has_boot_order": has_boot_order,
        "has_boot_next": has_boot_next,
        "zpool_bin_present": zpool_bin_present,
        "use_sprout_live_eval_skipped": not use_sprout_checked,
        "hardware_stage4a_status": "skipped:operator-gated",
    }
    encoded = json.dumps(payload, sort_keys=True)
    if contains_unredacted_identifier(encoded):
        raise SafetyError("refuse:unredacted-identifier")
    return payload


def _base_state() -> PreflightState:
    return PreflightState(
        lanzaboote_entry_present=True,
        use_sprout_default=False,
        secondary_esp_distinct=True,
        rpool_snapshot_taken=True,
        nvram_snapshot_taken=True,
        primary_esp_untouched=True,
        secure_boot_enabled=True,
    )


def run_self_test() -> dict[str, Any]:
    state = _base_state()
    stages: list[dict[str, Any]] = []

    # 1. Preflight safety invariants
    ok_inv = (
        state.lanzaboote_entry_present
        and not state.use_sprout_default
        and state.secondary_esp_distinct
        and state.primary_esp_untouched
    )
    stages.append({"name": "preflight_safety_invariants", "status": "pass" if ok_inv else "fail"})

    # 2. Secondary ESP target guard accepts clean ephemeral path
    target_ok = False
    try:
        p = validate_secondary_target("/tmp/elysian-secondary-esp-stage4a")
        target_ok = str(p) == "/tmp/elysian-secondary-esp-stage4a"
    except SafetyError:
        target_ok = False
    stages.append({"name": "secondary_esp_target_guard", "status": "pass" if target_ok else "fail"})

    # 3. Inert operator plan generation
    plan = build_operator_bootnext_plan(state)
    plan_ok = (
        plan["executed"] is False
        and plan["operator_gated"] is True
        and plan["nvram_mutated"] is False
        and not contains_unredacted_identifier(json.dumps(plan))
    )
    stages.append({"name": "bootnext_operator_plan", "status": "pass" if plan_ok else "fail"})

    # 4. Healthy trial boot path
    healthy = simulate_trial_boot(
        state, secondary_healthy=True, boot_id_advanced=True, sentinel_present=True
    )
    ok_h = (
        healthy["active_boot_target"] == "secondary-trial-ok"
        and healthy["bootnext_after_boot"] is None
        and healthy["auto_rollback_triggered"] is False
        and healthy["primary_lanzaboote_intact"] is True
        and healthy["nvram_mutated"] is False
    )
    stages.append({"name": "trial_boot_healthy_path", "status": "pass" if ok_h else "fail"})

    # 5. Automatic rollback path on hang / health fail / missing sentinel
    rb_hang = simulate_trial_boot(
        state, secondary_healthy=False, boot_id_advanced=False, sentinel_present=False
    )
    rb_no_sentinel = simulate_trial_boot(
        state, secondary_healthy=True, boot_id_advanced=True, sentinel_present=False
    )
    ok_rb = (
        rb_hang["active_boot_target"] == "primary-lanzaboote"
        and rb_hang["auto_rollback_triggered"] is True
        and rb_no_sentinel["active_boot_target"] == "primary-lanzaboote"
        and rb_no_sentinel["auto_rollback_triggered"] is True
        and rb_hang["rpool_mutated"] is False
    )
    stages.append({"name": "trial_boot_auto_rollback_path", "status": "pass" if ok_rb else "fail"})

    # 6. Refusal of primary ESP, host config, and usePhiLia093/useSprout=true
    ref_ok = True
    for bad_path in (
        "/boot/EFI/Linux",
        "/efi/EFI/systemd",
        "/var/lib/sbctl/keys",
        "/dev/nvme0n1p1",
        "/home/user/nixos/hosts/cyrene/default.nix",
    ):
        try:
            validate_secondary_target(bad_path)
            ref_ok = False
        except SafetyError:
            pass
    try:
        build_operator_bootnext_plan(
            PreflightState(
                lanzaboote_entry_present=True,
                use_sprout_default=True,
                secondary_esp_distinct=True,
                rpool_snapshot_taken=True,
                nvram_snapshot_taken=True,
                primary_esp_untouched=True,
                secure_boot_enabled=True,
            )
        )
        ref_ok = False
    except SafetyError as exc:
        if str(exc) != "refuse:use-sprout-must-remain-false":
            ref_ok = False
    stages.append({"name": "refusal_primary_esp_and_host_config", "status": "pass" if ref_ok else "fail"})

    # 7. Refusal of mutating efibootmgr flags & identifier leaks
    leak_ok = True
    for bad_args in (["--bootnext", "0001"], ["-n", "0001"], ["--delete-bootnum"], ["-o", "0001"]):
        try:
            validate_readonly_efibootmgr_args(bad_args)
            leak_ok = False
        except SafetyError as exc:
            if str(exc) != "refuse:nvram-mutation-forbidden":
                leak_ok = False
    leak_ok = leak_ok and contains_unredacted_identifier("123e4567-e89b-12d3-a456-426614174000")
    leak_ok = leak_ok and contains_unredacted_identifier("eui.0123456789abcdef")
    stages.append({"name": "refusal_nvram_mutation_and_leaks", "status": "pass" if leak_ok else "fail"})

    passed = sum(1 for s in stages if s["status"] == "pass")
    failed = sum(1 for s in stages if s["status"] == "fail")
    skipped = sum(1 for s in stages if s["status"] == "skip")
    verdict = "fail" if failed else ("incomplete" if skipped else "pass")
    exit_code = 1 if failed else (2 if skipped else 0)
    return {
        "schema": SCHEMA,
        "read_only": True,
        "nvram_mutated": False,
        "primary_esp_untouched": True,
        "writes_performed": 0,
        "secrets_read": False,
        "serials_emitted": False,
        "accounting_ok": (passed + failed + skipped) == len(stages),
        "total": len(stages),
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "overall": {"verdict": verdict, "exit_code": exit_code},
        "stages": stages,
    }


def validate_report(report: Any) -> list[str]:
    """Fail-closed validator for `elysian-cyrene-bootnext-preflight/v1` reports."""
    errors: list[str] = []
    if not isinstance(report, dict):
        return ["report must be a dict"]
    if report.get("schema") != SCHEMA:
        errors.append(f"unexpected schema: {report.get('schema')!r}")
    for key in ("read_only", "primary_esp_untouched"):
        if report.get(key) is not True:
            errors.append(f"{key} must be true")
    for key in ("nvram_mutated", "secrets_read", "serials_emitted"):
        if report.get(key) is not False:
            errors.append(f"{key} must be false")
    if type(report.get("writes_performed")) is not int or report.get("writes_performed") != 0:
        errors.append("writes_performed must be integer 0")
    if contains_unredacted_identifier(json.dumps(report, sort_keys=True)):
        errors.append("report contains unredacted identifier or private key marker")

    if report.get("mode") == "probe-host":
        return errors

    if report.get("accounting_ok") is not True:
        errors.append("accounting_ok must be true")
    stages = report.get("stages")
    if not isinstance(stages, list):
        errors.append("stages must be a list")
        return errors
    names: list[str] = []
    passed = 0
    failed = 0
    skipped = 0
    for idx, entry in enumerate(stages):
        if not isinstance(entry, dict):
            errors.append(f"stage[{idx}] must be a dict")
            continue
        name = entry.get("name")
        if isinstance(name, str):
            names.append(name)
        status = entry.get("status")
        if status == "pass":
            passed += 1
        elif status == "fail":
            failed += 1
        elif status == "skip":
            reason = entry.get("skip_reason")
            if not isinstance(reason, str) or not reason.startswith("skipped:") or len(reason) <= 8:
                errors.append(f"stage[{idx}] skip requires non-empty skipped:<reason>")
            skipped += 1
        else:
            errors.append(f"stage[{idx}] invalid status: {status!r}")
    if tuple(names) != PLAN_STAGES:
        errors.append("stage names must match PLAN_STAGES exactly")
    if report.get("total") != len(stages):
        errors.append("total mismatch")
    if (passed, failed, skipped) != (
        report.get("passed"),
        report.get("failed"),
        report.get("skipped"),
    ):
        errors.append("stage count mismatch")
    overall = report.get("overall")
    if not isinstance(overall, dict):
        errors.append("overall must be a dict")
    else:
        exp_verdict = "fail" if failed else ("incomplete" if skipped else "pass")
        exp_exit = 1 if failed else (2 if skipped else 0)
        if overall.get("verdict") != exp_verdict:
            errors.append(f"overall.verdict mismatch: expected {exp_verdict!r}")
        if type(overall.get("exit_code")) is not int or overall.get("exit_code") != exp_exit:
            errors.append(f"overall.exit_code mismatch: expected {exp_exit}")
    return errors


def _emit(payload: dict[str, Any], out_path: str | None = None) -> None:
    text = json.dumps(payload, indent=2) + "\n"
    if out_path is not None:
        safe = validate_secondary_target(out_path)
        safe.parent.mkdir(parents=True, exist_ok=True)
        safe.write_text(text, encoding="utf-8")
    sys.stdout.write(text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="elysian-cyrene-bootnext-preflight")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("plan")
    probe_p = sub.add_parser("probe-host")
    probe_p.add_argument("--out", default=None)
    sub.add_parser("self-test")
    val_p = sub.add_parser("validate-report")
    val_p.add_argument("--report", required=True)
    args = parser.parse_args(argv)

    if args.cmd == "plan":
        out = {
            "schema": SCHEMA,
            "planned": len(PLAN_STAGES),
            "stages": list(PLAN_STAGES),
            "read_only": True,
            "nvram_mutated": False,
            "primary_esp_untouched": True,
            "operator_plan": build_operator_bootnext_plan(_base_state()),
            "accounting_ok": True,
        }
        _emit(out)
        return 0

    if args.cmd == "probe-host":
        try:
            payload = probe_host_readonly()
            _emit(payload, out_path=args.out)
            return 0
        except SafetyError as exc:
            _emit({"schema": SCHEMA, "error": str(exc), "read_only": True})
            return 1

    if args.cmd == "self-test":
        report = run_self_test()
        errs = validate_report(report)
        if errs or report["failed"] != 0:
            _emit({"report": report, "errors": errs})
            return 1
        _emit(report)
        return 0

    if args.cmd == "validate-report":
        with open(args.report, "r", encoding="utf-8") as f:
            report = json.load(f)
        errs = validate_report(report)
        _emit({"errors": errs, "ok": not errs})
        return 0 if not errs else 1

    return 2


if __name__ == "__main__":
    sys.exit(main())
