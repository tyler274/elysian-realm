#!/usr/bin/env python3
"""Elysia Cyrene Secure Boot (PhiLia093 OVMF + swtpm) dual-NVMe ZFS VM soak harness.

Strictly ephemeral and fail-closed: refuses host block devices, live ZFS pools,
private key material, and protected source checkouts (checking both raw and
`os.path.realpath`-resolved paths). Never synthesizes passing VM executions
when QEMU, OVMF, swtpm, KVM, or guest images are unavailable.
"""

from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path
import shutil
import sys
import tempfile
from typing import Any

SCHEMA_VERSION = "elysian-cyrene-vm-e2e-soak/v1"

PLAN_STAGES: tuple[str, ...] = (
    "guard_ephemeral_workspace",
    "philia093_secureboot_ovmf_swtpm",
    "dual_nvme_synthetic_zfs_mirror",
    "liveusb_boot_and_installer_dry_run",
    "iso_eject_and_cold_reboot",
    "gui_tty_xhci_input_smoke",
    "network_fw_wireguard_ssh_smoke",
    "repeated_soak_cycles",
    "report_accounting_and_cleanup",
)

VALID_STATUSES = frozenset({"pass", "fail", "skipped"})

PROTECTED_CHECKOUT_NAMES: tuple[str, ...] = (
    "moss-kernel",
    "sprout",
    "nixos",
    "elysian-realm",
    "wild",
    "mimalloc",
    "linux",
    "DabneyMoeWebsite",
)

FORBIDDEN_EXACT_OR_PREFIXES: tuple[str, ...] = (
    "/dev/nvme",
    "/dev/sd",
    "/dev/hd",
    "/dev/vd",
    "/dev/zd",
    "/dev/loop",
    "/dev/dm-",
    "/dev/mapper",
    "/dev/disk",
    "/dev/zfs",
    "/var/lib/sbctl",
    "/boot",
    "/etc",
    "/sys",
    "/proc",
    "/run/secrets",
)

MIN_CYCLES = 1
MAX_CYCLES = 100
DEFAULT_CYCLES = 3
DEFAULT_MEM_MIB = 4096
DEFAULT_VCPUS = 4
MIN_MEM_MIB = 512
MAX_MEM_MIB = 65536
MIN_VCPUS = 1
MAX_VCPUS = 64

CYRENE_VM_PROFILE: dict[str, Any] = {
    "name": "cyrene-vm-e2e-soak",
    "machine": "q35",
    "smm": True,
    "secure_boot": True,
    "bootloader": "PhiLia093",
    "tpm": "swtpm-tpm2-tis",
    "nvme_synthetic_count": 2,
    "zfs_ashift": 12,
    "agents_feature_count": 18,
    "rpool_feature_count": 19,
    "gpu": "virtio-gpu-pci",
    "usb": "qemu-xhci+usb-kbd",
    "net_isolation": "none-by-default",
}


class SafetyError(ValueError):
    """Raised when a path or parameter violates soak safety invariants."""


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_nonneg_number(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value)) and float(value) >= 0.0


def _forbidden_roots() -> list[str]:
    home = os.path.realpath(os.path.expanduser("~"))
    roots = [
        os.path.join(home, ".ssh"),
        os.path.join(home, ".cargo", "credentials.toml"),
        os.path.join(home, ".cargo", "credentials"),
    ]
    code_root = os.path.join(home, "code")
    for name in PROTECTED_CHECKOUT_NAMES:
        roots.append(os.path.join(code_root, name))
    return roots


def _matches_forbidden(candidate: str) -> str | None:
    norm = os.path.normpath(candidate)
    if norm == "/":
        return "root filesystem '/' is forbidden"
    for prefix in FORBIDDEN_EXACT_OR_PREFIXES:
        if prefix.endswith(("/nvme", "/sd", "/hd", "/vd", "/zd", "/loop", "/dm-")):
            if norm.startswith(prefix):
                return f"forbidden host device path prefix: {prefix}"
        else:
            if norm == prefix or norm.startswith(prefix + "/"):
                return f"forbidden system/secret path: {prefix}"
    for root in _forbidden_roots():
        norm_root = os.path.normpath(root)
        if norm == norm_root or norm.startswith(norm_root + "/"):
            return f"forbidden protected checkout or secret path: {norm_root}"
    return None


def validate_ephemeral_path(raw_path: str, *, label: str = "path") -> str:
    """Validate that `raw_path` (and its symlink target) is safe and non-protected."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise SafetyError(f"{label} must be a non-empty string")
    if "\x00" in raw_path:
        raise SafetyError(f"{label} contains NUL byte")

    expanded = os.path.expanduser(raw_path)
    raw_reason = _matches_forbidden(os.path.abspath(expanded))
    if raw_reason is not None:
        raise SafetyError(f"{label} rejected: {raw_reason}")

    resolved = os.path.realpath(expanded)
    res_reason = _matches_forbidden(resolved)
    if res_reason is not None:
        raise SafetyError(f"{label} symlink target rejected ({resolved}): {res_reason}")

    if os.path.exists(resolved):
        st = os.lstat(resolved)
        # Never accept block or character devices even via unexpected paths.
        mode_type = st.st_mode & 0o170000
        if mode_type in (0o060000, 0o020000):
            raise SafetyError(f"{label} resolves to a device node: {resolved}")

    return resolved


def validate_vm_resources(cycles: int, mem_mib: int, vcpus: int) -> None:
    """Validate bounded VM resource and soak-cycle parameters."""
    if not _is_strict_int(cycles) or not (MIN_CYCLES <= cycles <= MAX_CYCLES):
        raise SafetyError(f"cycles must be an integer in [{MIN_CYCLES}, {MAX_CYCLES}]")
    if not _is_strict_int(mem_mib) or not (MIN_MEM_MIB <= mem_mib <= MAX_MEM_MIB):
        raise SafetyError(f"mem_mib must be an integer in [{MIN_MEM_MIB}, {MAX_MEM_MIB}]")
    if not _is_strict_int(vcpus) or not (MIN_VCPUS <= vcpus <= MAX_VCPUS):
        raise SafetyError(f"vcpus must be an integer in [{MIN_VCPUS}, {MAX_VCPUS}]")


def _compute_overall(stages: list[dict[str, Any]]) -> tuple[dict[str, int], dict[str, Any]]:
    passed = sum(1 for s in stages if s["status"] == "pass")
    failed = sum(1 for s in stages if s["status"] == "fail")
    skipped = sum(1 for s in stages if s["status"] == "skipped")
    total = len(stages)
    counts = {"pass": passed, "fail": failed, "skip": skipped, "total": total}
    if failed > 0:
        overall = {"verdict": "fail", "exit_code": 1}
    elif skipped > 0:
        overall = {"verdict": "incomplete", "exit_code": 2}
    else:
        overall = {"verdict": "pass", "exit_code": 0}
    return counts, overall


def _make_stage(name: str, status: str, reason: str, duration_ms: float = 0.0) -> dict[str, Any]:
    return {
        "name": name,
        "status": status,
        "reason": reason,
        "duration_ms": round(float(duration_ms), 3),
    }


def build_plan(cycles: int = DEFAULT_CYCLES) -> dict[str, Any]:
    """Return the deterministic soak plan dictionary."""
    validate_vm_resources(cycles, DEFAULT_MEM_MIB, DEFAULT_VCPUS)
    return {
        "schema": SCHEMA_VERSION,
        "profile": CYRENE_VM_PROFILE,
        "cycles": cycles,
        "stages": list(PLAN_STAGES),
        "safety_invariants": {
            "read_only_host": True,
            "secrets_read": False,
            "host_devices_touched": [],
            "real_pools_forbidden": ["agents", "rpool"],
            "symlink_realpath_guard": True,
        },
    }


def build_qemu_dry_run(
    *,
    workdir: str,
    ovmf_code: str | None = None,
    ovmf_vars: str | None = None,
    esp_img: str | None = None,
    nvme0: str | None = None,
    nvme1: str | None = None,
    iso: str | None = None,
    cycles: int = DEFAULT_CYCLES,
    mem_mib: int = DEFAULT_MEM_MIB,
    vcpus: int = DEFAULT_VCPUS,
    accel: str = "tcg",
) -> dict[str, Any]:
    """Build deterministic swtpm + QEMU q35 command lines without executing them."""
    if accel not in ("kvm", "tcg"):
        raise SafetyError(f"unsupported accel '{accel}' (expected 'kvm' or 'tcg')")
    validate_vm_resources(cycles, mem_mib, vcpus)

    safe_work = validate_ephemeral_path(workdir, label="workdir")
    code_path = validate_ephemeral_path(
        ovmf_code or os.path.join(safe_work, "OVMF_CODE.secboot.fd"),
        label="ovmf_code",
    )
    vars_path = validate_ephemeral_path(
        ovmf_vars or os.path.join(safe_work, "OVMF_VARS.enrolled.fd"),
        label="ovmf_vars",
    )
    esp_path = validate_ephemeral_path(
        esp_img or os.path.join(safe_work, "philia093-esp.img"),
        label="esp_img",
    )
    nvme0_path = validate_ephemeral_path(
        nvme0 or os.path.join(safe_work, "synthetic-nvme0.raw"),
        label="nvme0",
    )
    nvme1_path = validate_ephemeral_path(
        nvme1 or os.path.join(safe_work, "synthetic-nvme1.raw"),
        label="nvme1",
    )
    iso_path = validate_ephemeral_path(iso, label="iso") if iso else None

    tpm_dir = os.path.join(safe_work, "swtpm")
    tpm_sock = os.path.join(tpm_dir, "swtpm-sock")
    serial_log = os.path.join(safe_work, "serial.log")
    qmp_sock = os.path.join(safe_work, "qmp.sock")

    swtpm_argv = [
        "swtpm",
        "socket",
        "--tpm2",
        "--tpmstate",
        f"dir={tpm_dir}",
        "--ctrl",
        f"type=unixio,path={tpm_sock}",
        "--log",
        "level=0",
    ]

    qemu_argv = [
        "qemu-system-x86_64",
        "-machine",
        f"q35,accel={accel},smm=on",
        "-global",
        "driver=cfi.pflash01,property=secure,value=on",
        "-m",
        f"{mem_mib}M",
        "-smp",
        str(vcpus),
        "-cpu",
        "host" if accel == "kvm" else "qemu64",
        "-display",
        "none",
        "-no-reboot",
        "-net",
        "none",
        "-serial",
        f"file:{serial_log}",
        "-qmp",
        f"unix:{qmp_sock},server=on,wait=off",
        "-chardev",
        f"socket,id=chrtpm,path={tpm_sock}",
        "-tpmdev",
        "emulator,id=tpm0,chardev=chrtpm",
        "-device",
        "tpm-tis,tpmdev=tpm0",
        "-drive",
        f"if=pflash,format=raw,readonly=on,file={code_path}",
        "-drive",
        f"if=pflash,format=raw,file={vars_path}",
        "-drive",
        f"id=esp0,if=none,format=raw,file={esp_path}",
        "-device",
        "ide-hd,drive=esp0",
        "-drive",
        f"id=nvme0,if=none,format=raw,file={nvme0_path}",
        "-device",
        "nvme,serial=SYNTH-NVME-0001,drive=nvme0",
        "-drive",
        f"id=nvme1,if=none,format=raw,file={nvme1_path}",
        "-device",
        "nvme,serial=SYNTH-NVME-0002,drive=nvme1",
        "-device",
        "virtio-gpu-pci",
        "-device",
        "qemu-xhci",
        "-device",
        "usb-kbd",
    ]
    if iso_path is not None:
        qemu_argv.extend(["-cdrom", iso_path])

    return {
        "schema": SCHEMA_VERSION,
        "mode": "dry-run-qemu",
        "executed": False,
        "cycles": cycles,
        "accel": accel,
        "read_only_host": True,
        "secrets_read": False,
        "host_devices_touched": [],
        "workdir": safe_work,
        "swtpm_argv": swtpm_argv,
        "qemu_argv": qemu_argv,
    }


def validate_report(report: Any) -> list[str]:
    """Strictly validate a soak report JSON document; returns list of errors."""
    errors: list[str] = []
    if not isinstance(report, dict):
        return ["report root must be a JSON object"]

    if report.get("schema") != SCHEMA_VERSION:
        errors.append(f"invalid schema: expected {SCHEMA_VERSION!r}")

    if report.get("accounting_ok") is not True:
        errors.append("accounting_ok must be strictly true")
    if report.get("read_only_host") is not True:
        errors.append("read_only_host must be strictly true")
    if report.get("secrets_read") is not False:
        errors.append("secrets_read must be strictly false")
    if report.get("host_devices_touched") != []:
        errors.append("host_devices_touched must be an empty list")

    cycles = report.get("cycles")
    if not _is_strict_int(cycles) or not (MIN_CYCLES <= cycles <= MAX_CYCLES):
        errors.append(f"cycles must be an integer in [{MIN_CYCLES}, {MAX_CYCLES}]")

    stages = report.get("stages")
    if not isinstance(stages, list):
        errors.append("stages must be a list")
        return errors

    seen_names: list[str] = []
    passed = 0
    failed = 0
    skipped = 0
    for idx, stage in enumerate(stages):
        if not isinstance(stage, dict):
            errors.append(f"stage[{idx}] must be an object")
            continue
        name = stage.get("name")
        if not isinstance(name, str) or not name:
            errors.append(f"stage[{idx}].name must be a non-empty string")
        else:
            seen_names.append(name)
        status = stage.get("status")
        if status not in VALID_STATUSES:
            errors.append(f"stage[{idx}].status invalid: {status!r}")
        elif status == "pass":
            passed += 1
        elif status == "fail":
            failed += 1
        elif status == "skipped":
            skipped += 1
            reason = stage.get("reason")
            if not isinstance(reason, str) or not reason.startswith("skipped:"):
                errors.append(f"stage[{idx}] skipped reason must start with 'skipped:'")
        if not isinstance(stage.get("reason"), str):
            errors.append(f"stage[{idx}].reason must be a string")
        if not _is_finite_nonneg_number(stage.get("duration_ms")):
            errors.append(f"stage[{idx}].duration_ms must be a finite non-negative number")

    if tuple(seen_names) != PLAN_STAGES:
        errors.append("stage names must match PLAN_STAGES in exact order with no duplicates")

    counts = report.get("counts")
    if not isinstance(counts, dict):
        errors.append("counts must be an object")
    else:
        for key, expected in (
            ("pass", passed),
            ("fail", failed),
            ("skip", skipped),
            ("total", len(stages)),
        ):
            val = counts.get(key)
            if not _is_strict_int(val) or val != expected:
                errors.append(f"counts.{key} mismatch: got {val!r}, expected {expected}")
        if (
            all(_is_strict_int(counts.get(k)) for k in ("pass", "fail", "skip", "total"))
            and counts["pass"] + counts["fail"] + counts["skip"] != counts["total"]
        ):
            errors.append("counts.pass + counts.fail + counts.skip != counts.total")

    overall = report.get("overall")
    if not isinstance(overall, dict):
        errors.append("overall must be an object")
    else:
        exp_verdict = "fail" if failed > 0 else ("incomplete" if skipped > 0 else "pass")
        exp_rc = 1 if failed > 0 else (2 if skipped > 0 else 0)
        if overall.get("verdict") != exp_verdict:
            errors.append(
                f"overall.verdict mismatch: got {overall.get('verdict')!r}, expected {exp_verdict!r}"
            )
        rc = overall.get("exit_code")
        if not _is_strict_int(rc) or rc != exp_rc:
            errors.append(f"overall.exit_code mismatch: got {rc!r}, expected {exp_rc}")

    return errors


def run_soak(
    *,
    workdir: str,
    vm_image: str | None = None,
    ovmf_code: str | None = None,
    ovmf_vars: str | None = None,
    cycles: int = DEFAULT_CYCLES,
    accel: str = "auto",
) -> dict[str, Any]:
    """Execute safety guards and probe prerequisites; emit honest skipped:* when absent."""
    if accel not in ("auto", "kvm", "tcg"):
        raise SafetyError(f"unsupported accel '{accel}'")
    validate_vm_resources(cycles, DEFAULT_MEM_MIB, DEFAULT_VCPUS)
    safe_work = validate_ephemeral_path(workdir, label="workdir")

    stages: list[dict[str, Any]] = [
        _make_stage(
            "guard_ephemeral_workspace",
            "pass",
            f"validated ephemeral workspace {safe_work}",
        )
    ]

    qemu_bin = shutil.which("qemu-system-x86_64")
    swtpm_bin = shutil.which("swtpm")
    has_kvm = os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.R_OK | os.W_OK)

    safe_img = validate_ephemeral_path(vm_image, label="vm_image") if vm_image else None
    safe_code = validate_ephemeral_path(ovmf_code, label="ovmf_code") if ovmf_code else None
    safe_vars = validate_ephemeral_path(ovmf_vars, label="ovmf_vars") if ovmf_vars else None

    if accel == "kvm" and not has_kvm:
        vm_skip = "skipped:no-kvm"
    elif qemu_bin is None or swtpm_bin is None:
        vm_skip = "skipped:no-qemu-tools"
    elif not safe_code or not safe_vars or not os.path.isfile(safe_code) or not os.path.isfile(safe_vars):
        vm_skip = "skipped:no-ovmf"
    elif not safe_img or not os.path.isfile(safe_img):
        vm_skip = "skipped:no-vm-image"
    else:
        vm_skip = "skipped:vm-execution-not-wired"

    for stage_name in PLAN_STAGES[1:-1]:
        stages.append(_make_stage(stage_name, "skipped", vm_skip))

    # Final stage verifies accounting integrity on the collected report itself.
    stages.append(
        _make_stage(
            "report_accounting_and_cleanup",
            "pass",
            "fail-closed accounting verified; zero host devices or secrets touched",
        )
    )

    counts, overall = _compute_overall(stages)
    report: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "mode": "run",
        "cycles": cycles,
        "accel_requested": accel,
        "kvm_available": has_kvm,
        "qemu_available": qemu_bin is not None,
        "swtpm_available": swtpm_bin is not None,
        "accounting_ok": True,
        "read_only_host": True,
        "secrets_read": False,
        "host_devices_touched": [],
        "stages": stages,
        "counts": counts,
        "overall": overall,
    }
    errs = validate_report(report)
    if errs:
        raise RuntimeError(f"internal report validation failure: {errs}")
    return report


def run_self_test() -> dict[str, Any]:
    """Run offline self-tests verifying guards, dry-run QEMU synthesis, and validator."""
    checks: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="elysian-soak-selftest-") as td:
        # 1. Forbidden host device and secret paths must fail closed.
        for bad in (
            "/dev/nvme0n1",
            "/dev/sda",
            "/dev/zfs",
            "/var/lib/sbctl/keys/db/db.key",
            os.path.expanduser("~/.cargo/credentials.toml"),
            os.path.expanduser("~/code/nixos/hosts/cyrene/default.nix"),
        ):
            try:
                validate_ephemeral_path(bad, label="test")
            except SafetyError:
                continue
            raise AssertionError(f"expected SafetyError for {bad}")
        checks.append({"name": "forbidden_paths_rejected", "status": "pass"})

        # 2. Symlink escaping into a forbidden path must fail closed via realpath.
        evil_link = os.path.join(td, "evil-nvme")
        os.symlink("/dev/nvme0n1", evil_link)
        try:
            validate_ephemeral_path(evil_link, label="symlink")
            raise AssertionError("expected SafetyError for symlink to /dev/nvme0n1")
        except SafetyError:
            pass
        checks.append({"name": "symlink_escape_rejected", "status": "pass"})

        # 3. Dry-run QEMU command generation obeys Secure Boot & net isolation.
        dry = build_qemu_dry_run(workdir=td, cycles=2, accel="tcg")
        assert dry["executed"] is False
        assert "-no-reboot" in dry["qemu_argv"]
        assert "none" in dry["qemu_argv"]
        assert "driver=cfi.pflash01,property=secure,value=on" in dry["qemu_argv"]
        assert dry["host_devices_touched"] == []
        checks.append({"name": "dry_run_qemu_invariants", "status": "pass"})

        # 4. Run emits honest skipped:* report passing strict validator.
        rep = run_soak(workdir=td, cycles=2, accel="auto")
        errs = validate_report(rep)
        assert not errs, f"unexpected validation errors: {errs}"
        assert rep["overall"]["verdict"] in ("incomplete", "pass")
        checks.append({"name": "honest_run_report_valid", "status": "pass"})

        # 5. Tampered report must fail validation.
        bad_rep = json.loads(json.dumps(rep))
        bad_rep["counts"]["pass"] = 99
        assert validate_report(bad_rep), "tampered counts must fail validation"
        checks.append({"name": "tampered_report_rejected", "status": "pass"})

    return {
        "schema": SCHEMA_VERSION,
        "mode": "self-test",
        "checks": checks,
        "overall": {"verdict": "pass", "exit_code": 0},
    }


def _emit(payload: dict[str, Any], out_path: str | None = None) -> None:
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if out_path:
        safe_out = validate_ephemeral_path(out_path, label="out")
        Path(safe_out).parent.mkdir(parents=True, exist_ok=True)
        Path(safe_out).write_text(text, encoding="utf-8")
    sys.stdout.write(text)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_plan = sub.add_parser("plan", help="Emit deterministic soak plan JSON")
    p_plan.add_argument("--cycles", type=int, default=DEFAULT_CYCLES)

    sub.add_parser("self-test", help="Run offline safety and validator self-tests")

    p_dry = sub.add_parser("dry-run-qemu", help="Emit deterministic swtpm + QEMU argv without running")
    p_dry.add_argument("--workdir", required=True)
    p_dry.add_argument("--ovmf-code")
    p_dry.add_argument("--ovmf-vars")
    p_dry.add_argument("--esp-img")
    p_dry.add_argument("--nvme0")
    p_dry.add_argument("--nvme1")
    p_dry.add_argument("--iso")
    p_dry.add_argument("--cycles", type=int, default=DEFAULT_CYCLES)
    p_dry.add_argument("--mem-mib", type=int, default=DEFAULT_MEM_MIB)
    p_dry.add_argument("--vcpus", type=int, default=DEFAULT_VCPUS)
    p_dry.add_argument("--accel", choices=("kvm", "tcg"), default="tcg")
    p_dry.add_argument("--out")

    p_run = sub.add_parser("run", help="Probe prerequisites and emit honest soak report JSON")
    p_run.add_argument("--workdir", required=True)
    p_run.add_argument("--vm-image")
    p_run.add_argument("--ovmf-code")
    p_run.add_argument("--ovmf-vars")
    p_run.add_argument("--cycles", type=int, default=DEFAULT_CYCLES)
    p_run.add_argument("--accel", choices=("auto", "kvm", "tcg"), default="auto")
    p_run.add_argument("--out")

    p_val = sub.add_parser("validate-report", help="Strictly validate a soak report JSON file")
    p_val.add_argument("--report", required=True)

    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.command == "plan":
            _emit(build_plan(cycles=args.cycles))
            return 0
        if args.command == "self-test":
            res = run_self_test()
            _emit(res)
            return int(res["overall"]["exit_code"])
        if args.command == "dry-run-qemu":
            res = build_qemu_dry_run(
                workdir=args.workdir,
                ovmf_code=args.ovmf_code,
                ovmf_vars=args.ovmf_vars,
                esp_img=args.esp_img,
                nvme0=args.nvme0,
                nvme1=args.nvme1,
                iso=args.iso,
                cycles=args.cycles,
                mem_mib=args.mem_mib,
                vcpus=args.vcpus,
                accel=args.accel,
            )
            _emit(res, args.out)
            return 0
        if args.command == "run":
            res = run_soak(
                workdir=args.workdir,
                vm_image=args.vm_image,
                ovmf_code=args.ovmf_code,
                ovmf_vars=args.ovmf_vars,
                cycles=args.cycles,
                accel=args.accel,
            )
            _emit(res, args.out)
            return int(res["overall"]["exit_code"])
        if args.command == "validate-report":
            safe_rep = validate_ephemeral_path(args.report, label="report")
            raw = json.loads(Path(safe_rep).read_text(encoding="utf-8"))
            errors = validate_report(raw)
            payload = {"ok": len(errors) == 0, "errors": errors}
            _emit(payload)
            return 0 if not errors else 1
    except SafetyError as exc:
        sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}, indent=2) + "\n")
        return 3
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}, indent=2) + "\n")
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
