#!/usr/bin/env python3
"""Non-destructive rpool dual-boot readiness gate and Hyper-V/KVM/SVM parity runner.

Wave 29 Track 29C (DAB-684, Refs #41, Refs #42).

Safety invariants:
- Strictly read-only (``read_only: True``, ``writes_performed: 0``, ``nvram_modified: False``).
- Keeps NixOS fallback as the primary default boot target (``BootNext`` one-shot only).
- Requires both a valid Tier D scratch soak certificate and a valid Tier C ``agents``
  read-only certificate before setting ``dualboot_authorized: True``.
- Refuses symlinks and forbidden host/secret paths (``/dev/nvme*``, ``/boot``,
  ``/efi``, ``/var/lib/sbctl``, ``/etc/secureboot``, private keys) via ``realpath``.
- Fails closed whenever ``zpool`` is unavailable in live probe mode.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "elysian-rpool-dualboot-gate/v1"
CERT_SCHEMA_VERSION = "elysian-cert/v1"
VIRT_SCHEMA_VERSION = "elysian-virt-parity/v1"

# Exact active ZFS feature sets matching live pool topology ground truth.
AGENTS_18_FEATURES: tuple[str, ...] = (
    "empty_bpobj",
    "lz4_compress",
    "spacemap_histogram",
    "enabled_txg",
    "hole_birth",
    "extensible_dataset",
    "embedded_data",
    "userobj_accounting",
    "encryption",
    "project_quota",
    "spacemap_v2",
    "log_spacemap",
    "zstd_compress",
    "zilsaxattr",
    "head_errlog",
    "block_cloning",
    "vdev_zaps_v2",
    "block_cloning_endian",
)
RPOOL_19_FEATURES: tuple[str, ...] = AGENTS_18_FEATURES + ("large_dnode",)

FORBIDDEN_HOST_DEV_PREFIXES: tuple[str, ...] = (
    "/dev/nvme",
    "/dev/sd",
    "/dev/vd",
    "/dev/hd",
)
FORBIDDEN_HOST_DIR_PREFIXES: tuple[str, ...] = (
    "/dev/disk",
    "/var/lib/sbctl",
    "/etc/secureboot",
    "/boot",
    "/efi",
    "/sys/firmware/efi/efivars",
)
FORBIDDEN_SECRET_RE = re.compile(
    r"(^|/)(id_rsa|id_ed25519|id_ecdsa|authorized_keys|shadow|gshadow)($|\.)"
    r"|\.(key|pem|p12|pfx|der|gpg|kdbx)$"
    r"|(/|^)sbctl/keys(/|$)",
    re.IGNORECASE,
)
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

VALID_BUCKETS: tuple[str, ...] = ("pass", "fail", "skipped")

REQUIRED_GATE_IDS: tuple[str, ...] = (
    "nixos-default-boot",
    "bootnext-only-mode",
    "use-sprout-default-false",
    "rpool-readonly-mount",
    "rpool-sectors-written-zero",
    "rpool-zpool-features-19",
    "agents-zpool-features-18",
    "tier-d-scratch-soak-cert",
    "tier-c-agents-ro-cert",
    "nvram-snapshot-present",
)

REQUIRED_VIRT_IDS: tuple[str, ...] = (
    "kvm-device-present",
    "cpu-svm-or-vmx-flag",
    "nested-virt-enabled",
    "hyperv-enlightenments-checklist",
    "svm-npt-vmcb-checklist",
    "virt-guest-safety-dryrun",
)

HYPERV_REQUIRED_FEATURES: tuple[str, ...] = (
    "vp_index",
    "synic",
    "stimer",
    "hv_tlbflush",
    "hv_ipi",
    "hv_time",
)
SVM_REQUIRED_FEATURES: tuple[str, ...] = (
    "npt",
    "decode_assists",
    "flush_by_asid",
    "vgif",
    "avic",
    "nested_vmexit_roundtrip",
)


@dataclass(frozen=True)
class GateResult:
    """Single deterministic evaluation gate outcome."""

    id: str
    status: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {"id": self.id, "status": self.status, "detail": self.detail}


def is_forbidden_secret_path(path: str) -> bool:
    """Return True if ``path`` or its resolved target resembles secret material."""
    raw = os.path.normpath(os.path.abspath(path))
    resolved = os.path.realpath(path)
    return bool(FORBIDDEN_SECRET_RE.search(raw) or FORBIDDEN_SECRET_RE.search(resolved))


def is_forbidden_host_path(path: str) -> bool:
    """Return True if ``path`` resolves to a forbidden host device or boot/key dir."""
    resolved = os.path.realpath(path)
    for prefix in FORBIDDEN_HOST_DEV_PREFIXES:
        if resolved.startswith(prefix):
            return True
    for d in FORBIDDEN_HOST_DIR_PREFIXES:
        if resolved == d or resolved.startswith(d + "/"):
            return True
    return False


def assert_safe_read_path(path: str, *, refuse_symlink: bool = True) -> Path:
    """Validate that an input file path is safe to read (no symlinks/secrets/host devs)."""
    if not path or "\x00" in path:
        raise ValueError("empty-or-nul-path")
    if refuse_symlink and os.path.islink(path):
        raise ValueError(f"symlink-refused:{path}")
    if is_forbidden_host_path(path):
        raise ValueError(f"forbidden-host-path:{path}")
    if is_forbidden_secret_path(path):
        raise ValueError(f"forbidden-secret-path:{path}")
    return Path(os.path.realpath(path))


def assert_safe_write_path(path: str) -> Path:
    """Validate that an output report path cannot overwrite host boot/key/device paths."""
    if not path or "\x00" in path:
        raise ValueError("empty-or-nul-path")
    if os.path.islink(path):
        raise ValueError(f"symlink-refused:{path}")
    if is_forbidden_host_path(path):
        raise ValueError(f"forbidden-host-path:{path}")
    if is_forbidden_secret_path(path):
        raise ValueError(f"forbidden-secret-path:{path}")
    return Path(os.path.realpath(path))


def load_json_mapping(path: str) -> tuple[dict[str, Any], str]:
    """Safely load a JSON object from ``path`` and return ``(data, sha256_hex)``."""
    safe_path = assert_safe_read_path(path, refuse_symlink=True)
    raw = safe_path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    parsed = json.loads(raw.decode("utf-8"))
    if not isinstance(parsed, Mapping):
        raise ValueError(f"json-root-not-object:{path}")
    return dict(parsed), digest


def emit_json(payload: Mapping[str, Any], out_path: str | None) -> None:
    """Write deterministic JSON to stdout or a validated ``--out`` path."""
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if out_path is None:
        sys.stdout.write(text)
        return
    safe_out = assert_safe_write_path(out_path)
    safe_out.parent.mkdir(parents=True, exist_ok=True)
    safe_out.write_text(text, encoding="utf-8")


def default_zpool_reader(args: tuple[str, ...]) -> str:
    """Execute a read-only ``zpool`` command; fail closed if binary is missing or times out."""
    zpool = shutil.which("zpool")
    if zpool is None:
        raise RuntimeError("zpool-binary-missing")
    # Strict allowlist: never permit mutating zpool subcommands.
    if not args or args[0] not in ("status", "get", "list"):
        raise RuntimeError(f"zpool-subcommand-refused:{args}")
    try:
        proc = subprocess.run(
            [zpool, *args],
            check=False,
            capture_output=True,
            text=True,
            timeout=15,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("zpool-timeout") from exc
    if proc.returncode != 0:
        raise RuntimeError(f"zpool-rc-{proc.returncode}")
    return proc.stdout


def _is_exact_zero_int(val: Any) -> bool:
    """Return True strictly for integer ``0`` (rejects ``bool`` ``False``)."""
    return isinstance(val, int) and not isinstance(val, bool) and val == 0


def _recount_gates(gates: list[GateResult]) -> dict[str, int]:
    counts = {"pass": 0, "fail": 0, "skipped": 0}
    for g in gates:
        if g.status not in counts:
            raise ValueError(f"invalid-gate-status:{g.id}:{g.status}")
        counts[g.status] += 1
    return counts


def _feature_set_check(
    provided: Any, expected: tuple[str, ...], label: str
) -> GateResult:
    if not isinstance(provided, list) or not all(isinstance(x, str) for x in provided):
        return GateResult(label, "fail", "active-features-not-string-list")
    provided_set = set(provided)
    expected_set = set(expected)
    missing = sorted(expected_set - provided_set)
    extra = sorted(provided_set - expected_set)
    if missing or extra:
        return GateResult(
            label,
            "fail",
            f"feature-mismatch:missing={missing},extra={extra}",
        )
    return GateResult(label, "pass", f"exact-{len(expected)}-features-verified")


def validate_certificate(
    cert: Any,
    *,
    expected_tier: str,
    expected_features: tuple[str, ...],
    require_zero_writes: bool,
    allow_simulated: bool,
) -> tuple[bool, str]:
    """Strictly validate a Tier D scratch soak or Tier C agents RO certificate."""
    if cert is None:
        return False, "certificate-missing"
    if not isinstance(cert, Mapping):
        return False, "certificate-not-object"
    if cert.get("schema") != CERT_SCHEMA_VERSION:
        return False, f"bad-cert-schema:{cert.get('schema')!r}"
    if cert.get("tier") != expected_tier:
        return False, f"wrong-tier:{cert.get('tier')!r}!={expected_tier!r}"
    if cert.get("status") != "pass":
        return False, f"cert-status-not-pass:{cert.get('status')!r}"
    if cert.get("dry_run") is True and not allow_simulated:
        return False, "dry-run-cert-refused"
    if require_zero_writes and not _is_exact_zero_int(cert.get("writes_performed")):
        return False, f"nonzero-or-nonint-writes:{cert.get('writes_performed')!r}"
    digest = cert.get("evidence_sha256")
    if not isinstance(digest, str) or not SHA256_HEX_RE.match(digest):
        return False, "invalid-evidence-sha256"
    feat_res = _feature_set_check(
        cert.get("active_features"), expected_features, f"{expected_tier}-features"
    )
    if feat_res.status != "pass":
        return False, feat_res.detail
    if cert.get("simulated") is True and not allow_simulated:
        return False, "simulated-cert-refused"
    return True, f"valid-{expected_tier}-sha256={digest[:12]}"


def evaluate_dualboot_gate(
    manifest: Mapping[str, Any] | None,
    *,
    tier_d_cert: Mapping[str, Any] | None,
    tier_c_cert: Mapping[str, Any] | None,
    allow_simulated: bool = False,
    zpool_reader: Callable[[tuple[str, ...]], str] | None = None,
) -> dict[str, Any]:
    """Evaluate all 10 non-destructive rpool dual-boot readiness gates."""
    gates: list[GateResult] = []
    if manifest is None:
        manifest_map: Mapping[str, Any] = {}
        manifest_present = False
    elif isinstance(manifest, Mapping):
        manifest_map = manifest
        manifest_present = True
    else:
        raise ValueError("manifest-not-object")

    # 1-3: Boot default preservation invariants (never displace NixOS fallback).
    if not manifest_present:
        gates.append(GateResult("nixos-default-boot", "skipped", "manifest-not-provided"))
        gates.append(GateResult("bootnext-only-mode", "skipped", "manifest-not-provided"))
        gates.append(GateResult("use-sprout-default-false", "skipped", "manifest-not-provided"))
    else:
        nixos_default = manifest_map.get("nixos_default_boot") is True
        gates.append(
            GateResult(
                "nixos-default-boot",
                "pass" if nixos_default else "fail",
                "nixos-fallback-remains-primary"
                if nixos_default
                else "nixos-fallback-must-remain-default",
            )
        )
        bootnext_only = manifest_map.get("bootnext_only") is True
        gates.append(
            GateResult(
                "bootnext-only-mode",
                "pass" if bootnext_only else "fail",
                "one-shot-bootnext-enforced"
                if bootnext_only
                else "bootorder-mutation-refused",
            )
        )
        use_sprout_default = manifest_map.get("use_sprout_default")
        sprout_ok = use_sprout_default is False
        gates.append(
            GateResult(
                "use-sprout-default-false",
                "pass" if sprout_ok else "fail",
                "use-sprout-default-remains-false"
                if sprout_ok
                else f"use-sprout-default-unsafe:{use_sprout_default!r}",
            )
        )

    # 4-5: Strict read-only rpool + zero sectors_written delta.
    if not manifest_present:
        gates.append(GateResult("rpool-readonly-mount", "skipped", "manifest-not-provided"))
        gates.append(GateResult("rpool-sectors-written-zero", "skipped", "manifest-not-provided"))
    else:
        rpool_ro = manifest_map.get("rpool_readonly") is True
        gates.append(
            GateResult(
                "rpool-readonly-mount",
                "pass" if rpool_ro else "fail",
                "rpool-readonly-on" if rpool_ro else "rpool-must-be-readonly",
            )
        )
        sw_delta = manifest_map.get("rpool_sectors_written_delta")
        sw_ok = _is_exact_zero_int(sw_delta)
        gates.append(
            GateResult(
                "rpool-sectors-written-zero",
                "pass" if sw_ok else "fail",
                "sectors-written-delta-zero"
                if sw_ok
                else f"sectors-written-delta-invalid:{sw_delta!r}",
            )
        )

    # 6-7: Exact 19-feature rpool / 18-feature agents parity checks.
    if zpool_reader is not None:
        try:
            status_out = zpool_reader(("status", "-x", "rpool")).strip()
        except RuntimeError as exc:
            gates.append(GateResult("rpool-zpool-features-19", "fail", f"zpool-probe-failed:{exc}"))
            gates.append(GateResult("agents-zpool-features-18", "fail", f"zpool-probe-failed:{exc}"))
        else:
            if status_out != "pool 'rpool' is healthy":
                reason = f"zpool-unhealthy:{status_out or 'empty-output'}"
                gates.append(GateResult("rpool-zpool-features-19", "fail", reason))
                gates.append(GateResult("agents-zpool-features-18", "fail", reason))
            else:
                gates.append(
                    _feature_set_check(
                        manifest_map.get("rpool_active_features"),
                        RPOOL_19_FEATURES,
                        "rpool-zpool-features-19",
                    )
                )
                gates.append(
                    _feature_set_check(
                        manifest_map.get("agents_active_features"),
                        AGENTS_18_FEATURES,
                        "agents-zpool-features-18",
                    )
                )
    elif not manifest_present:
        gates.append(GateResult("rpool-zpool-features-19", "skipped", "manifest-not-provided"))
        gates.append(GateResult("agents-zpool-features-18", "skipped", "manifest-not-provided"))
    else:
        gates.append(
            _feature_set_check(
                manifest_map.get("rpool_active_features"),
                RPOOL_19_FEATURES,
                "rpool-zpool-features-19",
            )
        )
        gates.append(
            _feature_set_check(
                manifest_map.get("agents_active_features"),
                AGENTS_18_FEATURES,
                "agents-zpool-features-18",
            )
        )

    # 8: Tier D scratch soak certificate.
    if tier_d_cert is None:
        gates.append(GateResult("tier-d-scratch-soak-cert", "skipped", "certificate-missing"))
    else:
        ok_d, detail_d = validate_certificate(
            tier_d_cert,
            expected_tier="tier-d-scratch-soak",
            expected_features=RPOOL_19_FEATURES,
            require_zero_writes=False,
            allow_simulated=allow_simulated,
        )
        gates.append(GateResult("tier-d-scratch-soak-cert", "pass" if ok_d else "fail", detail_d))

    # 9: Tier C agents read-only certificate.
    if tier_c_cert is None:
        gates.append(GateResult("tier-c-agents-ro-cert", "skipped", "certificate-missing"))
    else:
        ok_c, detail_c = validate_certificate(
            tier_c_cert,
            expected_tier="tier-c-agents-ro",
            expected_features=AGENTS_18_FEATURES,
            require_zero_writes=True,
            allow_simulated=allow_simulated,
        )
        gates.append(GateResult("tier-c-agents-ro-cert", "pass" if ok_c else "fail", detail_c))

    # 10: Pre-migration NVRAM snapshot recorded (by SHA-256 digest, never reading keys).
    if not manifest_present:
        gates.append(GateResult("nvram-snapshot-present", "skipped", "manifest-not-provided"))
    else:
        snap = manifest_map.get("nvram_snapshot_sha256")
        snap_ok = isinstance(snap, str) and bool(SHA256_HEX_RE.match(snap))
        gates.append(
            GateResult(
                "nvram-snapshot-present",
                "pass" if snap_ok else "fail",
                f"nvram-snapshot-sha256={snap[:12]}" if snap_ok else "nvram-snapshot-missing-or-bad",
            )
        )

    counts = _recount_gates(gates)
    total = len(gates)
    accounting_ok = (counts["pass"] + counts["fail"] + counts["skipped"]) == total
    if counts["fail"] > 0:
        overall = "fail"
    elif counts["skipped"] > 0:
        overall = "skipped"
    else:
        overall = "pass"
    dualboot_authorized = overall == "pass" and accounting_ok

    return {
        "schema": SCHEMA_VERSION,
        "read_only": True,
        "writes_performed": 0,
        "nvram_modified": False,
        "secrets_read": False,
        "overall": overall,
        "dualboot_authorized": dualboot_authorized,
        "counts": counts,
        "total": total,
        "accounting_ok": accounting_ok,
        "gates": [g.to_dict() for g in gates],
    }


def _read_text_optional(path: str) -> str | None:
    try:
        return Path(path).read_text(encoding="utf-8")
    except OSError:
        return None


def _checklist_gate(gate_id: str, required: tuple[str, ...], reported: Any) -> GateResult:
    if reported is None:
        return GateResult(gate_id, "skipped", "probe-report-not-supplied")
    if not isinstance(reported, Mapping):
        return GateResult(gate_id, "fail", "probe-report-not-object")
    missing = [k for k in required if reported.get(k) is not True]
    if missing:
        return GateResult(gate_id, "fail", f"missing-or-false:{missing}")
    return GateResult(gate_id, "pass", f"all-{len(required)}-features-verified")


def check_virt_parity(
    *,
    kvm_path: str = "/dev/kvm",
    cpuinfo_path: str = "/proc/cpuinfo",
    kvm_amd_nested_path: str = "/sys/module/kvm_amd/parameters/nested",
    kvm_intel_nested_path: str = "/sys/module/kvm_intel/parameters/nested",
    hyperv_checklist: Mapping[str, Any] | None = None,
    svm_checklist: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Read-only Hyper-V/KVM/SVM nested virtualization parity probe."""
    gates: list[GateResult] = []

    kvm_exists = os.path.exists(kvm_path)
    gates.append(
        GateResult(
            "kvm-device-present",
            "pass" if kvm_exists else "skipped",
            f"present:{kvm_path}" if kvm_exists else f"absent:{kvm_path}",
        )
    )

    cpuinfo = _read_text_optional(cpuinfo_path)
    if cpuinfo is None:
        gates.append(GateResult("cpu-svm-or-vmx-flag", "skipped", f"unreadable:{cpuinfo_path}"))
    else:
        flags_line = " ".join(
            line.split(":", 1)[1]
            for line in cpuinfo.splitlines()
            if line.lower().startswith("flags") and ":" in line
        )
        tokens = set(flags_line.split())
        has_svm = "svm" in tokens
        has_vmx = "vmx" in tokens
        if has_svm or has_vmx:
            kind = "svm" if has_svm else "vmx"
            gates.append(GateResult("cpu-svm-or-vmx-flag", "pass", f"cpu-flag-{kind}-present"))
        else:
            gates.append(GateResult("cpu-svm-or-vmx-flag", "fail", "no-svm-or-vmx-flag"))

    nested_amd = _read_text_optional(kvm_amd_nested_path)
    nested_intel = _read_text_optional(kvm_intel_nested_path)
    amd_val = (nested_amd or "").strip()
    intel_val = (nested_intel or "").strip()
    if amd_val:
        src, raw_nested = "kvm_amd", amd_val
    elif intel_val:
        src, raw_nested = "kvm_intel", intel_val
    else:
        src, raw_nested = "", ""
    if raw_nested == "":
        gates.append(GateResult("nested-virt-enabled", "skipped", "nested-param-unreadable"))
    elif raw_nested in ("1", "Y", "y"):
        gates.append(GateResult("nested-virt-enabled", "pass", f"{src}:nested={raw_nested}"))
    else:
        gates.append(GateResult("nested-virt-enabled", "fail", f"nested-disabled:{raw_nested}"))

    gates.append(
        _checklist_gate("hyperv-enlightenments-checklist", HYPERV_REQUIRED_FEATURES, hyperv_checklist)
    )
    gates.append(_checklist_gate("svm-npt-vmcb-checklist", SVM_REQUIRED_FEATURES, svm_checklist))
    gates.append(GateResult("virt-guest-safety-dryrun", "pass", "read-only-no-vm-launched"))

    counts = _recount_gates(gates)
    overall = "fail" if counts["fail"] > 0 else ("skipped" if counts["skipped"] > 0 else "pass")
    return {
        "schema": VIRT_SCHEMA_VERSION,
        "read_only": True,
        "writes_performed": 0,
        "vm_launched": False,
        "overall": overall,
        "counts": counts,
        "total": len(gates),
        "accounting_ok": (counts["pass"] + counts["fail"] + counts["skipped"]) == len(gates),
        "gates": [g.to_dict() for g in gates],
    }


def validate_report(
    report: Any,
    required_ids: tuple[str, ...],
    *,
    is_dualboot: bool = False,
) -> tuple[bool, list[str]]:
    """Fail-closed schema and accounting validator for gate/parity reports."""
    errors: list[str] = []
    if not isinstance(report, Mapping):
        return False, ["report-must-be-object"]
    if report.get("read_only") is not True:
        errors.append("read_only-must-be-true")
    if not _is_exact_zero_int(report.get("writes_performed")):
        errors.append("writes_performed-must-be-zero")
    if is_dualboot and report.get("nvram_modified") is not False:
        errors.append("nvram_modified-must-be-false")
    if is_dualboot and report.get("secrets_read") is not False:
        errors.append("secrets_read-must-be-false")
    gates = report.get("gates")
    if not isinstance(gates, list):
        return False, ["gates-must-be-list"]

    recounted = {"pass": 0, "fail": 0, "skipped": 0}
    seen_ids: set[str] = set()
    for entry in gates:
        if not isinstance(entry, Mapping):
            errors.append("gate-entry-not-object")
            continue
        gid = entry.get("id")
        status = entry.get("status")
        if not isinstance(gid, str):
            errors.append("gate-id-not-string")
            continue
        if gid in seen_ids:
            errors.append(f"duplicate-gate-id:{gid}")
        seen_ids.add(gid)
        if status not in VALID_BUCKETS:
            errors.append(f"invalid-status:{gid}:{status!r}")
        else:
            recounted[status] += 1

    expected_ids = set(required_ids)
    if seen_ids != expected_ids:
        errors.append(
            f"gate-id-mismatch:missing={sorted(expected_ids - seen_ids)},extra={sorted(seen_ids - expected_ids)}"
        )

    if report.get("counts") != recounted:
        errors.append("counts-mismatch")
    if report.get("total") != len(gates):
        errors.append("total-mismatch")

    overall = report.get("overall")
    if overall not in VALID_BUCKETS:
        errors.append(f"invalid-overall:{overall!r}")
    elif recounted["fail"] > 0 and overall != "fail":
        errors.append(f"overall-must-be-fail-when-failures-present:{overall!r}")
    elif recounted["fail"] == 0 and recounted["skipped"] > 0 and overall == "pass":
        errors.append("overall-cannot-be-pass-with-skipped-gates")

    if (
        is_dualboot
        and report.get("dualboot_authorized") is True
        and (overall != "pass" or recounted["fail"] > 0 or recounted["skipped"] > 0)
    ):
        errors.append("dualboot-authorized-requires-overall-pass")
    return len(errors) == 0, errors


def _synthetic_cert(tier: str, features: tuple[str, ...]) -> dict[str, Any]:
    digest = hashlib.sha256(f"self-test:{tier}".encode("utf-8")).hexdigest()
    return {
        "schema": CERT_SCHEMA_VERSION,
        "tier": tier,
        "status": "pass",
        "dry_run": False,
        "simulated": True,
        "writes_performed": 0,
        "active_features": list(features),
        "evidence_sha256": digest,
    }


def _cmd_plan(args: argparse.Namespace) -> int:
    report = evaluate_dualboot_gate(None, tier_d_cert=None, tier_c_cert=None)
    emit_json(report, args.out)
    return 2 if report["overall"] == "skipped" else (0 if report["overall"] == "pass" else 1)


def _cmd_self_test(args: argparse.Namespace) -> int:
    snap = hashlib.sha256(b"self-test-nvram").hexdigest()
    good_manifest = {
        "nixos_default_boot": True,
        "bootnext_only": True,
        "use_sprout_default": False,
        "rpool_readonly": True,
        "rpool_sectors_written_delta": 0,
        "rpool_active_features": list(RPOOL_19_FEATURES),
        "agents_active_features": list(AGENTS_18_FEATURES),
        "nvram_snapshot_sha256": snap,
    }
    good = evaluate_dualboot_gate(
        good_manifest,
        tier_d_cert=_synthetic_cert("tier-d-scratch-soak", RPOOL_19_FEATURES),
        tier_c_cert=_synthetic_cert("tier-c-agents-ro", AGENTS_18_FEATURES),
        allow_simulated=True,
        zpool_reader=lambda _args: "pool 'rpool' is healthy\n",
    )
    ok_good, errs_good = validate_report(good, REQUIRED_GATE_IDS, is_dualboot=True)
    # Must refuse simulated certs when allow_simulated=False.
    refused = evaluate_dualboot_gate(
        good_manifest,
        tier_d_cert=_synthetic_cert("tier-d-scratch-soak", RPOOL_19_FEATURES),
        tier_c_cert=_synthetic_cert("tier-c-agents-ro", AGENTS_18_FEATURES),
        allow_simulated=False,
    )
    payload = {
        "schema": SCHEMA_VERSION,
        "self_test": True,
        "ok": ok_good and good["dualboot_authorized"] is True and refused["dualboot_authorized"] is False,
        "errors": errs_good,
        "simulated_authorized_when_allowed": good["dualboot_authorized"],
        "simulated_refused_by_default": refused["dualboot_authorized"] is False,
    }
    emit_json(payload, args.out)
    return 0 if payload["ok"] else 1


def _cmd_evaluate(args: argparse.Namespace) -> int:
    manifest = load_json_mapping(args.manifest)[0] if args.manifest else None
    tier_d = load_json_mapping(args.tier_d_cert)[0] if args.tier_d_cert else None
    tier_c = load_json_mapping(args.tier_c_cert)[0] if args.tier_c_cert else None
    reader = default_zpool_reader if args.live_zpool else None
    report = evaluate_dualboot_gate(
        manifest,
        tier_d_cert=tier_d,
        tier_c_cert=tier_c,
        allow_simulated=args.allow_simulated_certs,
        zpool_reader=reader,
    )
    emit_json(report, args.out)
    if report["overall"] == "pass":
        return 0
    return 2 if report["overall"] == "skipped" else 1


def _cmd_virt_parity(args: argparse.Namespace) -> int:
    hv = load_json_mapping(args.hyperv_checklist)[0] if args.hyperv_checklist else None
    svm = load_json_mapping(args.svm_checklist)[0] if args.svm_checklist else None
    report = check_virt_parity(
        kvm_path=args.kvm_path,
        cpuinfo_path=args.cpuinfo_path,
        kvm_amd_nested_path=args.kvm_amd_nested_path,
        kvm_intel_nested_path=args.kvm_intel_nested_path,
        hyperv_checklist=hv,
        svm_checklist=svm,
    )
    emit_json(report, args.out)
    if report["overall"] == "pass":
        return 0
    return 2 if report["overall"] == "skipped" else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="elysian-rpool-dualboot-gate",
        description="Non-destructive rpool dual-boot readiness gate and Hyper-V/KVM/SVM parity runner.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_plan = sub.add_parser("plan", help="Emit the 10-gate readiness checklist (exit 2).")
    p_plan.add_argument("--out", default=None)
    p_plan.set_defaults(func=_cmd_plan)

    p_self = sub.add_parser("self-test", help="Run synthetic offline gate self-tests.")
    p_self.add_argument("--out", default=None)
    p_self.set_defaults(func=_cmd_self_test)

    p_eval = sub.add_parser("evaluate", help="Evaluate manifest + Tier D/C certs fail-closed.")
    p_eval.add_argument("--manifest", default=None)
    p_eval.add_argument("--tier-d-cert", dest="tier_d_cert", default=None)
    p_eval.add_argument("--tier-c-cert", dest="tier_c_cert", default=None)
    p_eval.add_argument("--live-zpool", action="store_true", default=False)
    p_eval.add_argument("--allow-simulated-certs", action="store_true", default=False)
    p_eval.add_argument("--out", default=None)
    p_eval.set_defaults(func=_cmd_evaluate)

    p_virt = sub.add_parser("check-virt-parity", help="Read-only Hyper-V/KVM/SVM parity probe.")
    p_virt.add_argument("--kvm-path", default="/dev/kvm")
    p_virt.add_argument("--cpuinfo-path", default="/proc/cpuinfo")
    p_virt.add_argument("--kvm-amd-nested-path", default="/sys/module/kvm_amd/parameters/nested")
    p_virt.add_argument("--kvm-intel-nested-path", default="/sys/module/kvm_intel/parameters/nested")
    p_virt.add_argument("--hyperv-checklist", default=None)
    p_virt.add_argument("--svm-checklist", default=None)
    p_virt.add_argument("--out", default=None)
    p_virt.set_defaults(func=_cmd_virt_parity)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
