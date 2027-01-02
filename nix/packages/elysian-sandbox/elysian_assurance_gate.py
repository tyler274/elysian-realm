#!/usr/bin/env python3
"""Unified Elysian assurance gate (`.#elysian-assurance-gate`, TYL-356).

Runs every Elysian domain oracle the flake defines against its Linux reference
mode and prints one JSON document: a verdict per oracle plus an overall
verdict.

Per-oracle verdicts:
  pass               the oracle exited 0
  fail               any other exit, a timeout, or a missing binary
  scaffold           a harness whose live run is not wired yet (exit 2, BLOCKED)
  skipped:<reason>   not run: `no-kvm`, `no-x86-64-v4` or `excluded`

Overall verdict and exit status:
  fail (1)        at least one oracle failed
  incomplete (2)  nothing failed, but something was skipped or is a scaffold
  pass (0)        every oracle ran and passed

A scaffold or skipped oracle never counts as passing.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import fcntl
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Callable, Mapping, Sequence

SCHEMA = "elysian-assurance-gate/v1"
EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_INCOMPLETE = 2
SCAFFOLD_EXIT = 2

# Ensure sibling adapter imports work both in-tree and from Nix store pylib.
_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

X86_64_V4_FLAGS = ("avx512f", "avx512bw", "avx512cd", "avx512dq", "avx512vl")

# Oracles named by TYL-356 / Wave 19 that the flake does not define yet.
ABSENT = (
    "elysian-compat-matrix",
)


@dataclass(frozen=True)
class Oracle:
    name: str
    app: str
    args: tuple[str, ...]
    kvm: bool = True
    x86_64_v4: bool = False
    scaffold: bool = False
    json_artifact: str | None = None
    requires_env: str | None = None

    @property
    def env(self) -> str:
        stem = self.app if self.app == "elysian-realm" else self.app.removeprefix("elysian-")
        return "ELYSIAN_ASSURANCE_" + stem.upper().replace("-", "_") + "_BIN"


# Host-only oracles first so a missing KVM still yields their verdicts quickly.
ORACLES: tuple[Oracle, ...] = (
    Oracle("elysian-ttd-check", "elysian-ttd-check", ("--self-test", "--quiet"), kvm=False),
    Oracle("elysian-tmr-chaos-conform", "elysian-tmr-chaos", ("conform",), kvm=False),
    Oracle("elysian-tmr-chaos", "elysian-tmr-chaos", ("run", "--json"), kvm=False, scaffold=True),
    Oracle("elysian-rdma-oracle", "elysian-rdma-oracle", ("run", "--json"), kvm=False, scaffold=True),
    Oracle(
        "elysian-cyrene-hw-oracle",
        "elysian-cyrene-hw-oracle",
        ("--qemu-topology-check", "--emit-json", "{tmp}/cyrene-hw-oracle.json", "--quiet"),
        kvm=False,
        json_artifact="cyrene-hw-oracle.json",
    ),
    Oracle("elysian-realm-info", "elysian-realm", ("info", "--json"), kvm=False),
    Oracle("elysian-realm-privilege-probe", "elysian-realm", ("privilege", "probe", "--json"), kvm=False),
    Oracle(
        "elysian-realm-sshd-dry-run",
        "elysian-realm",
        (
            "sshd",
            "--host-key",
            "/etc/ssh/ssh_host_ed25519_key",
            "--authorized-keys",
            "/etc/ssh/authorized_keys",
            "--sftp-root",
            "/srv/sftp",
            "--dry-run",
            "--json",
        ),
        kvm=False,
    ),
    Oracle(
        "elysian-zts-runner",
        "elysian-zts-runner",
        ("--json-out", "{tmp}/elysian-zts-runner.json"),
        kvm=False,
        json_artifact="elysian-zts-runner.json",
        requires_env="ELYSIAN_ELYSIA_ZFS_CLI",
    ),
    Oracle(
        "elysian-zts-live",
        "elysian-zts-live",
        ("plan", "--out", "{tmp}/elysian-zts-live.json", "--quiet"),
        kvm=False,
        json_artifact="elysian-zts-live.json",
    ),
    Oracle(
        "elysian-net-oracle",
        "elysian-net-oracle",
        ("plan", "--out", "{tmp}/elysian-net-oracle.json", "--quiet"),
        kvm=False,
        json_artifact="elysian-net-oracle.json",
    ),
    Oracle(
        "elysian-bpf-oracle",
        "elysian-bpf-oracle",
        ("--dry-run", "--out", "{tmp}/elysian-bpf-oracle.json"),
        kvm=False,
        json_artifact="elysian-bpf-oracle.json",
    ),
    Oracle(
        "elysian-asym-sched-oracle",
        "elysian-asym-sched-oracle",
        ("plan", "--out", "{tmp}/elysian-asym-sched-oracle.json", "--quiet"),
        kvm=False,
        json_artifact="elysian-asym-sched-oracle.json",
    ),
    Oracle(
        "elysian-cuda-oracle",
        "elysian-cuda-oracle",
        ("plan", "--out", "{tmp}/elysian-cuda-oracle.json", "--quiet"),
        kvm=False,
        json_artifact="elysian-cuda-oracle.json",
    ),
    Oracle(
        "elysian-gpu-vulkan-oracle",
        "elysian-gpu-vulkan-oracle",
        ("plan", "--out", "{tmp}/elysian-gpu-vulkan-oracle.json", "--quiet"),
        kvm=False,
        json_artifact="elysian-gpu-vulkan-oracle.json",
    ),
    Oracle(
        "cyrene-stage0-preflight",
        "cyrene-stage0-preflight",
        ("--json-out", "{tmp}/stage0-preflight.json"),
        kvm=False,
        json_artifact="stage0-preflight.json",
    ),
    Oracle(
        "cyrene-stage1-preflight",
        "cyrene-stage1-preflight",
        ("--json-out", "{tmp}/cyrene-stage1-preflight.json", "--quiet"),
        kvm=False,
        json_artifact="cyrene-stage1-preflight.json",
    ),
    Oracle(
        "elysian-stage1-oracle",
        "elysian-stage1-oracle",
        ("plan", "--out", "{tmp}/elysian-stage1-oracle.json", "--quiet"),
        kvm=False,
        json_artifact="elysian-stage1-oracle.json",
    ),
    Oracle(
        "elysian-stage2-oracle",
        "elysian-stage2-oracle",
        ("plan", "--out", "{tmp}/elysian-stage2-oracle.json", "--quiet"),
        kvm=False,
        json_artifact="elysian-stage2-oracle.json",
    ),
    Oracle(
        "elysian-oci-oracle",
        "elysian-oci-oracle",
        ("plan", "--out", "{tmp}/elysian-oci-oracle.json", "--quiet"),
        kvm=False,
        json_artifact="elysian-oci-oracle.json",
    ),
    Oracle(
        "elysian-nested-virt-oracle",
        "elysian-nested-virt-oracle",
        ("run", "--out", "{tmp}/elysian-nested-virt-oracle.json"),
        kvm=False,
        json_artifact="elysian-nested-virt-oracle.json",
    ),
    Oracle(
        "elysian-eac-oracle",
        "elysian-eac-oracle",
        ("plan", "--out", "{tmp}/elysian-eac-oracle.json", "--quiet"),
        kvm=False,
        json_artifact="elysian-eac-oracle.json",
    ),
    Oracle(
        "elysian-libc-oracle",
        "elysian-libc-oracle",
        ("plan", "--out", "{tmp}/elysian-libc-oracle.json", "--quiet"),
        kvm=False,
        json_artifact="elysian-libc-oracle.json",
    ),
    Oracle(
        "elysian-isolation-audit",
        "elysian-isolation-audit",
        ("run", "--iterations", "64"),
        kvm=False,
    ),
    Oracle(
        "elysian-hw-p16-gen2-oracle",
        "elysian-hw-p16-gen2-oracle",
        ("plan", "--out", "{tmp}/elysian-hw-p16-gen2-oracle.json", "--quiet"),
        kvm=False,
        json_artifact="elysian-hw-p16-gen2-oracle.json",
    ),
    Oracle(
        "elysian-hw-surface-arm64-oracle",
        "elysian-hw-surface-arm64-oracle",
        ("plan", "--out", "{tmp}/elysian-hw-surface-arm64-oracle.json", "--quiet"),
        kvm=False,
        json_artifact="elysian-hw-surface-arm64-oracle.json",
    ),
    Oracle(
        "elysian-browser-oracle",
        "elysian-browser-oracle",
        ("--host-probe", "--stage", "2", "--out", "{tmp}/browser-oracle.json", "--quiet"),
        kvm=False,
        json_artifact="browser-oracle.json",
    ),
    # Wave 26-32 VM soak, UX, P2P, benchmark, dual-boot, bootnext, and torture harnesses (DAB-697).
    Oracle(
        "elysian-cyrene-vm-e2e-soak",
        "elysian-cyrene-vm-e2e-soak",
        ("run", "--workdir", "{tmp}/soak", "--out", "{tmp}/elysian-cyrene-vm-e2e-soak.json"),
        kvm=False,
        json_artifact="elysian-cyrene-vm-e2e-soak.json",
    ),
    Oracle(
        "elysia-installer-ux-vm",
        "elysia-installer-ux-vm",
        ("qemu-cmd",),
        kvm=False,
    ),
    Oracle(
        "elysian-cuda-p2p-oracle",
        "elysian-cuda-p2p-oracle",
        ("self-test", "--out", "{tmp}/elysian-cuda-p2p-oracle.json"),
        kvm=False,
        json_artifact="elysian-cuda-p2p-oracle.json",
    ),
    Oracle(
        "elysian-stage4-bench",
        "elysian-stage4-bench",
        ("run", "--out", "{tmp}/elysian-stage4-bench.json"),
        kvm=False,
        json_artifact="elysian-stage4-bench.json",
    ),
    Oracle(
        "elysian-thinkpad-p16-oracle",
        "elysian-thinkpad-p16-oracle",
        ("plan", "--out", "{tmp}/elysian-thinkpad-p16-oracle.json"),
        kvm=False,
        json_artifact="elysian-thinkpad-p16-oracle.json",
    ),
    Oracle(
        "elysian-rpool-dualboot-gate",
        "elysian-rpool-dualboot-gate",
        ("plan", "--out", "{tmp}/elysian-rpool-dualboot-gate.json"),
        kvm=False,
        json_artifact="elysian-rpool-dualboot-gate.json",
    ),
    Oracle(
        "elysian-cyrene-bootnext-preflight",
        "elysian-cyrene-bootnext-preflight",
        ("self-test",),
        kvm=False,
    ),
    Oracle(
        "elysian-zfs-torture",
        "elysian-zfs-torture",
        ("self-test",),
        kvm=False,
    ),
    Oracle(
        "elysian-scratch-hw-torture",
        "elysian-scratch-hw-torture",
        ("self-test", "--out", "{tmp}/elysian-scratch-hw-torture.json"),
        kvm=False,
        json_artifact="elysian-scratch-hw-torture.json",
    ),
    Oracle(
        "elysian-zswap-bench",
        "elysian-zswap-bench",
        ("--host-probe", "--pressure-mb", "4", "--iterations", "2", "--emit-json", "{tmp}/elysian-zswap-bench.json", "--quiet"),
        kvm=False,
        json_artifact="elysian-zswap-bench.json",
    ),
    Oracle(
        "elysian-secprofile-on-off-bench",
        "elysian-secprofile-on-off-bench",
        ("--host-probe", "--iterations", "100", "--emit-json", "{tmp}/elysian-secprofile-on-off-bench.json", "--quiet"),
        kvm=False,
        json_artifact="elysian-secprofile-on-off-bench.json",
    ),
    Oracle("elysian-abi-oracle", "elysian-abi-oracle", ("--linux-oracle", "--quiet")),
    Oracle("elysian-abi-oracle-capability", "elysian-abi-oracle", ("--capability-sandbox", "--linux-oracle", "--quiet")),
    Oracle("elysian-abi-oracle-desktop", "elysian-abi-oracle", ("--desktop-runtime-test", "--linux-oracle", "--quiet")),
    Oracle("elysian-distro-matrix", "elysian-distro-oracle", ("--distro-matrix", "all", "--linux-oracle", "--quiet"), x86_64_v4=True),
    Oracle("elysian-rt-bench", "elysian-rt-bench", ("--linux-oracle", "--quiet")),
    Oracle("elysian-perf-bench", "elysian-perf-bench", ("--linux-oracle", "--quiet")),
    Oracle("elysian-redteam", "elysian-redteam", ("--linux-oracle", "--quiet")),
    Oracle("elysian-redteam-race-torture", "elysian-redteam", ("--linux-oracle", "--race-torture", "--quiet")),
    Oracle("elysian-diff-fuzz", "elysian-diff-fuzz", ("--linux-oracle", "--quiet")),
    Oracle("elysian-zfs-oracle", "elysian-zfs-oracle", ("generate", "--suite", "m1", "--out", "{tmp}")),
    Oracle("elysian-chaos-monkey", "elysian-chaos-monkey", ("--mode", "storage", "--quiet")),
    Oracle("elysian-cyrene-readiness", "elysian-cyrene-readiness", ("--quiet",), x86_64_v4=True),
)


KVM_GET_API_VERSION = 0xAE00
KVM_API_VERSION = 12


def kvm_available(path: str = "/dev/kvm") -> bool:
    """True only if `path` opens read-write and answers as a KVM device."""
    try:
        fd = os.open(path, os.O_RDWR | os.O_CLOEXEC)
    except OSError:
        return False
    try:
        return fcntl.ioctl(fd, KVM_GET_API_VERSION) == KVM_API_VERSION
    except OSError:
        return False
    finally:
        os.close(fd)


def x86_64_v4_available(cpuinfo: str = "/proc/cpuinfo") -> bool:
    try:
        text = Path(cpuinfo).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    for line in text.splitlines():
        if line.startswith("flags"):
            flags = set(line.split(":", 1)[-1].split())
            return all(f in flags for f in X86_64_V4_FLAGS)
    return False


def skip_reason(
    oracle: Oracle,
    *,
    excluded: bool,
    has_kvm: bool,
    has_v4: bool,
    has_required_env: bool = True,
) -> str | None:
    if excluded:
        return "excluded"
    if oracle.kvm and not has_kvm:
        return "no-kvm"
    if oracle.x86_64_v4 and not has_v4:
        return "no-x86-64-v4"
    if oracle.requires_env and not has_required_env:
        return "no-" + oracle.requires_env.removeprefix("ELYSIAN_").lower().replace("_", "-")
    return None


def classify(oracle: Oracle, rc: int, stdout: str) -> tuple[str, str | None]:
    """Maps an oracle exit to a verdict. Only an explicit BLOCKED report is a scaffold."""
    if rc == 0:
        return "pass", None
    if oracle.scaffold and rc == SCAFFOLD_EXIT:
        try:
            payload = json.loads(stdout)
        except json.JSONDecodeError:
            payload = None
        if isinstance(payload, dict) and payload.get("status") == "BLOCKED":
            return "scaffold", str(payload.get("blocker") or "BLOCKED")
        return "fail", "exit 2 without a BLOCKED report"
    return "fail", f"exit {rc}"


def _extra_args_for(oracle: Oracle) -> list[str]:
    if oracle.name == "elysian-zts-runner":
        elysia_zfs_cli = os.environ.get("ELYSIAN_ELYSIA_ZFS_CLI")
        return ["--elysia-zfs-cli", elysia_zfs_cli] if elysia_zfs_cli else []
    if oracle.name != "elysian-cyrene-hw-oracle":
        return []
    extra: list[str] = []
    elysia_dir = os.environ.get("ELYSIAN_ELYSIA_KERNEL_DIR")
    if elysia_dir:
        extra.extend(["--check-matrix", "--elysia", elysia_dir])
    kernel_bin = os.environ.get("ELYSIAN_ELYSIA_KERNEL_BIN")
    if kernel_bin:
        extra.extend(["--qemu-boot-kernel", kernel_bin])
    sysfs_dir = os.environ.get("ELYSIAN_COMPARE_SYSFS")
    if sysfs_dir:
        extra.extend(["--compare-sysfs", sysfs_dir])
    return extra


def _classify_accounting_oracle(
    oracle_name: str,
    rc: int,
    artifact_payload: dict | None,
    *,
    schema: str,
    skip_verdict: str,
    skip_msg: str,
    require_flag: str = "accounting_ok",
) -> tuple[str, str | None]:
    if (
        isinstance(artifact_payload, dict)
        and artifact_payload.get("schema") == schema
        and artifact_payload.get(require_flag) is True
        and isinstance(artifact_payload.get("overall"), dict)
    ):
        ov = artifact_payload["overall"].get("verdict")
        if rc == 0 and ov == "pass":
            return "pass", None
        if rc == SCAFFOLD_EXIT and ov == "incomplete":
            return skip_verdict, skip_msg
    return "fail", f"{oracle_name} exited {rc} without valid {schema} report"


def _classify_with_artifact(
    oracle: Oracle,
    rc: int,
    stdout: str,
    artifact_payload: dict | None,
) -> tuple[str, str | None]:
    if oracle.name == "elysian-stage1-oracle":
        inv = artifact_payload.get("inventory") or {} if isinstance(artifact_payload, dict) else {}
        return _classify_accounting_oracle(
            oracle.name,
            rc,
            artifact_payload,
            schema="elysian-stage1-oracle/v1",
            skip_verdict="skipped:no-stage1-guest",
            skip_msg=f"Stage 1 oracle chain validated ({inv.get('stage_count')} stages); live guest runs not executed",
        )
    if oracle.name == "elysian-isolation-audit" and rc == 0:
        try:
            payload = json.loads(stdout)
        except json.JSONDecodeError:
            payload = None
        if (
            isinstance(payload, dict)
            and payload.get("schema") == "elysian-isolation-audit/v1"
            and payload.get("accounting_ok") is True
            and payload.get("verdict") == "pass"
            and payload.get("failed") == 0
        ):
            return "pass", None
        return "fail", "elysian-isolation-audit exited 0 without valid passing JSON report"
    _plan_incomplete_specs = {
        "elysian-stage2-oracle": ("elysian-stage2-oracle/v1", "skipped:no-stage2-guest", "Stage 2 oracle chain validated; live QEMU+OVMF+swtpm guest not executed"),
        "elysian-oci-oracle": ("elysian-oci-oracle/v1", "skipped:no-oci-runtime", "OCI 1.2.0 oracle matrix validated; live rootless elysian-oci run not executed"),
        "elysian-nested-virt-oracle": ("elysian-nested-virt-oracle/v1", "skipped:no-nested-virt-guest", "Nested virtualization oracle checked host; L1/L2 guest images not supplied"),
        "elysian-eac-oracle": ("elysian-eac-oracle/v1", "skipped:no-eac-guest", "EAC v2 enrollment oracle matrix validated; live UKI guest boot not executed"),
        "elysian-libc-oracle": ("elysian-libc-oracle/v1", "skipped:no-libc-guest", "Libc oracle matrix validated; live glibc/musl/eyra/elysian-relibc guest not executed"),
        "elysian-hw-p16-gen2-oracle": ("elysian-hw-p16-gen2-oracle/v1", "skipped:no-p16-gen2-hw", "ThinkPad P16 Gen 2 (21FA002TUS) oracle matrix validated; bare-metal run pending"),
        "elysian-hw-surface-arm64-oracle": ("elysian-hw-surface-arm64-oracle/v1", "skipped:no-surface-arm64-hw", "Surface Pro 11 X1E80100 oracle matrix validated; bare-metal run pending"),
    }
    if oracle.name in _plan_incomplete_specs:
        exp_schema, skip_verdict, skip_msg = _plan_incomplete_specs[oracle.name]
        return _classify_accounting_oracle(
            oracle.name,
            rc,
            artifact_payload,
            schema=exp_schema,
            skip_verdict=skip_verdict,
            skip_msg=skip_msg,
        )
    if oracle.name == "cyrene-stage1-preflight":
        return _classify_accounting_oracle(
            oracle.name,
            rc,
            artifact_payload,
            schema="cyrene-stage1-preflight/v1",
            skip_verdict="skipped:partial-hardware",
            skip_msg="Read-only Cyrene Stage 1 preflight completed with optional hardware checks skipped",
            require_flag="read_only",
        )
    if oracle.name == "elysian-asym-sched-oracle":
        inv = artifact_payload.get("inventory") or {} if isinstance(artifact_payload, dict) else {}
        return _classify_accounting_oracle(
            oracle.name,
            rc,
            artifact_payload,
            schema="elysian-asym-sched-oracle/v1",
            skip_verdict="skipped:no-asym-sched-guest",
            skip_msg=f"Asym-sched oracle matrix validated ({inv.get('topology_count')} topologies); live guest/multi-arch HW runs not executed",
        )
    if oracle.name == "elysian-cuda-oracle":
        inv = artifact_payload.get("inventory") or {} if isinstance(artifact_payload, dict) else {}
        return _classify_accounting_oracle(
            oracle.name,
            rc,
            artifact_payload,
            schema="elysian-cuda-oracle/v1",
            skip_verdict="skipped:no-cuda-guest",
            skip_msg=f"CUDA SDK oracle matrix validated ({inv.get('suite_count')} suites); live NVIDIA/Linux v7.4 A/B run not executed",
        )
    if oracle.name == "elysian-gpu-vulkan-oracle":
        inv = artifact_payload.get("inventory") or {} if isinstance(artifact_payload, dict) else {}
        return _classify_accounting_oracle(
            oracle.name,
            rc,
            artifact_payload,
            schema="elysian-gpu-vulkan-oracle/v1",
            skip_verdict="skipped:no-gpu-vulkan-guest",
            skip_msg=f"Vulkan 1.4 GPU oracle matrix validated ({inv.get('suite_count')} suites); live wgpu/Burn/CubeCL/coop-matrix run not executed",
        )
    if oracle.name == "elysian-net-oracle":
        return _classify_accounting_oracle(
            oracle.name,
            rc,
            artifact_payload,
            schema="elysian-net-oracle/v1",
            skip_verdict="skipped:no-net-guest",
            skip_msg="Sovereign network oracle matrix validated (plan); live Firecracker/QEMU/SSH guest run not executed",
        )
    if oracle.name == "elysian-bpf-oracle" and rc == 0:
        if (
            isinstance(artifact_payload, dict)
            and artifact_payload.get("schema") == "elysian-bpf-oracle-run/v1"
            and artifact_payload.get("ratchet_ok") is True
        ):
            mode = artifact_payload.get("mode")
            if mode == "dry-run":
                return (
                    "skipped:no-bpf-guest",
                    "eBPF oracle ratchet validated (dry-run); live host/guest probe not executed",
                )
            if mode in ("host-probe", "linux-oracle", "elysia"):
                return "pass", None
            return "fail", f"elysian-bpf-oracle exited 0 with unexpected mode {mode!r}"
        return "fail", "elysian-bpf-oracle exited 0 without valid passing ratchet artifact"
    if oracle.name == "elysian-zts-live":
        inv = artifact_payload.get("inventory") or {} if isinstance(artifact_payload, dict) else {}
        return _classify_accounting_oracle(
            oracle.name,
            rc,
            artifact_payload,
            schema="elysian-zts-live/v1",
            skip_verdict="skipped:no-zts-guest",
            skip_msg=f"181-suite live ZTS accounting verified ({inv.get('suite_count')} suites / {inv.get('total_ksh_tests')} scripts); guest execution not run",
        )
    if oracle.name == "elysian-zswap-bench":
        if (
            isinstance(artifact_payload, dict)
            and artifact_payload.get("schema") == "elysian-zswap-bench/v1"
            and isinstance(artifact_payload.get("overall"), dict)
        ):
            ov = artifact_payload["overall"].get("verdict")
            ec = artifact_payload["overall"].get("exit_code")
            mode = artifact_payload.get("mode")
            metrics = artifact_payload.get("metrics")
            if type(ec) is int:
                if (
                    rc == 0
                    and ov == "pass"
                    and ec == 0
                    and mode in ("host-probe", "guest-kernel")
                    and isinstance(metrics, dict)
                    and type(metrics.get("corrupt_pages")) is int
                    and metrics.get("corrupt_pages") == 0
                    and isinstance(metrics.get("samples_ms"), list)
                    and len(metrics["samples_ms"]) > 0
                    and all(type(s) in (int, float) and math.isfinite(s) and s >= 0 for s in metrics["samples_ms"])
                ):
                    return "pass", None
                if (
                    rc == SCAFFOLD_EXIT
                    and ov == "incomplete"
                    and ec == SCAFFOLD_EXIT
                    and mode in ("dry-run", "guest-kernel")
                ):
                    return (
                        "skipped:no-zswap-guest",
                        "zswap reclaim benchmark validated (incomplete); live reclaim run not executed",
                    )
        return "fail", f"elysian-zswap-bench exited {rc} without valid passing reclaim artifact"
    if oracle.name == "elysian-secprofile-on-off-bench":
        if (
            isinstance(artifact_payload, dict)
            and artifact_payload.get("schema") == "elysian-secprofile-on-off-bench/v1"
            and isinstance(artifact_payload.get("overall"), dict)
        ):
            ov = artifact_payload["overall"].get("verdict")
            ec = artifact_payload["overall"].get("exit_code")
            mode = artifact_payload.get("mode")
            metrics = artifact_payload.get("metrics")
            if type(ec) is int:
                if (
                    rc == 0
                    and ov == "pass"
                    and ec == 0
                    and mode in ("host-probe", "guest-kernel")
                    and isinstance(metrics, dict)
                    and metrics.get("nnp_enabled") is True
                    and type(metrics.get("baseline_ms")) in (int, float)
                    and math.isfinite(metrics["baseline_ms"])
                    and metrics["baseline_ms"] > 0
                    and type(metrics.get("hardened_ms")) in (int, float)
                    and math.isfinite(metrics["hardened_ms"])
                    and metrics["hardened_ms"] > 0
                    and type(metrics.get("overhead_pct")) in (int, float)
                    and math.isfinite(metrics["overhead_pct"])
                    and type(metrics.get("max_overhead_pct")) in (int, float)
                    and math.isfinite(metrics["max_overhead_pct"])
                    and metrics["overhead_pct"] <= metrics["max_overhead_pct"]
                ):
                    return "pass", None
                if (
                    rc == SCAFFOLD_EXIT
                    and ov == "incomplete"
                    and ec == SCAFFOLD_EXIT
                    and mode in ("dry-run", "guest-kernel")
                ):
                    return (
                        "skipped:no-secprofile-guest",
                        "secprofile ON-vs-OFF benchmark validated (incomplete); live guest run not executed",
                    )
        return "fail", f"elysian-secprofile-on-off-bench exited {rc} without valid passing secprofile artifact"
    if oracle.name == "elysian-browser-oracle":
        if (
            isinstance(artifact_payload, dict)
            and isinstance(artifact_payload.get("overall"), dict)
            and type(artifact_payload.get("stage2_exemptions")) is int
            and artifact_payload.get("stage2_exemptions") == 0
        ):
            ov = artifact_payload["overall"].get("verdict")
            tiers = artifact_payload.get("tiers") or {}
            if rc == 0 and ov == "pass":
                return "pass", None
            if rc == SCAFFOLD_EXIT and ov == "incomplete" and tiers.get("sandbox_probe") == "pass":
                return (
                    "skipped:no-live-browsers",
                    "Stage 2 host sandbox probe passed (zero exemptions); live Wayland browser runs skipped",
                )
        return "fail", f"elysian-browser-oracle exited {rc} without valid zero-exemption report"
    if oracle.name == "elysian-cyrene-hw-oracle":
        if (
            isinstance(artifact_payload, dict)
            and artifact_payload.get("schema") == "elysian-cyrene-hw-oracle/v1"
            and isinstance(artifact_payload.get("overall"), dict)
        ):
            ov = artifact_payload["overall"].get("verdict")
            tiers = artifact_payload.get("tiers") or {}
            if rc == 0 and ov == "pass":
                return "pass", None
            if rc == SCAFFOLD_EXIT and ov == "incomplete":
                if tiers.get("static_source_matrix") == "skipped:not-requested" and tiers.get("emulated_qemu_q35") == "pass":
                    return "skipped:no-elysia", "QEMU q35 probe passed; set ELYSIAN_ELYSIA_KERNEL_DIR to run matrix check"
                if tiers.get("emulated_qemu_q35") == "skipped:no-qemu":
                    return "skipped:no-qemu", "qemu-system-x86_64 not available"
        return "fail", f"elysian-cyrene-hw-oracle exited {rc} without valid cyrene-hw-oracle report"
    if oracle.name == "elysian-cyrene-vm-e2e-soak":
        if (
            isinstance(artifact_payload, dict)
            and artifact_payload.get("schema") == "elysian-cyrene-vm-e2e-soak/v1"
            and artifact_payload.get("accounting_ok") is True
            and artifact_payload.get("read_only_host") is True
            and artifact_payload.get("host_devices_touched") == []
            and artifact_payload.get("secrets_read") is False
            and isinstance(artifact_payload.get("overall"), dict)
        ):
            ov = artifact_payload["overall"].get("verdict")
            if rc == 0 and ov == "pass":
                return "pass", None
            if rc == SCAFFOLD_EXIT and ov == "incomplete":
                return (
                    "skipped:hardware-required",
                    "Cyrene VM soak prerequisites checked; pass --bringup-summary for live N=3 KVM evidence",
                )
        return "fail", f"elysian-cyrene-vm-e2e-soak exited {rc} without valid read-only soak report"
    if oracle.name == "elysia-installer-ux-vm" and rc == 0:
        try:
            payload = json.loads(stdout)
        except json.JSONDecodeError:
            payload = None
        if isinstance(payload, dict) and payload.get("status") == "skipped:no-vm-image":
            return (
                "skipped:hardware-required",
                "Installer UX VM QEMU command validated; no VM image supplied",
            )
        return "fail", "elysia-installer-ux-vm exited 0 without valid qemu-cmd status"
    if oracle.name == "elysian-cuda-p2p-oracle":
        if (
            isinstance(artifact_payload, dict)
            and artifact_payload.get("schema") == "elysian-cuda-p2p-oracle/v1"
            and artifact_payload.get("accounting_ok") is True
            and artifact_payload.get("read_only") is True
            and type(artifact_payload.get("writes_performed")) is int
            and artifact_payload.get("writes_performed") == 0
            and isinstance(artifact_payload.get("overall"), dict)
        ):
            ov = artifact_payload["overall"].get("verdict")
            if rc == 0 and ov == "pass":
                return "pass", None
            if rc == SCAFFOLD_EXIT and ov == "incomplete":
                return (
                    "skipped:hardware-required",
                    "CUDA SDK / Linux 7.4 io_uring dma-buf P2P self-test passed; live GPU/NVMe hardware probe skipped",
                )
        return "fail", f"elysian-cuda-p2p-oracle exited {rc} without valid read-only report"
    if oracle.name == "elysian-stage4-bench":
        if (
            isinstance(artifact_payload, dict)
            and artifact_payload.get("schema_version") == "elysian-stage4-bench/v1"
            and artifact_payload.get("all_budgets_ok") is True
        ):
            if rc == 0 and artifact_payload.get("status") == "pass" and artifact_payload.get("hardware_blocked") is False:
                return "pass", None
            if rc == SCAFFOLD_EXIT and artifact_payload.get("reason") == "skipped:hardware-required":
                return (
                    "skipped:hardware-required",
                    "Stage 4 differential benchmark budgets passed on synthetic-offline fixtures; bare-metal run required",
                )
        return "fail", f"elysian-stage4-bench exited {rc} without valid passing budgets report"
    if oracle.name == "elysian-thinkpad-p16-oracle":
        if (
            isinstance(artifact_payload, dict)
            and artifact_payload.get("schema") == "elysian-thinkpad-p16-oracle/v1"
            and artifact_payload.get("accounting_ok") is True
            and artifact_payload.get("read_only") is True
            and isinstance(artifact_payload.get("overall"), dict)
        ):
            ov = artifact_payload["overall"].get("verdict")
            if rc == 0 and ov == "pass":
                return "pass", None
            if rc == SCAFFOLD_EXIT and ov == "incomplete":
                return (
                    "skipped:hardware-required",
                    "ThinkPad P16 Gen 2 (21FA002TUS) oracle matrix validated; physical hardware required",
                )
        return "fail", f"elysian-thinkpad-p16-oracle exited {rc} without valid read-only report"
    if oracle.name == "elysian-rpool-dualboot-gate":
        if (
            isinstance(artifact_payload, dict)
            and artifact_payload.get("schema") == "elysian-rpool-dualboot-gate/v1"
            and artifact_payload.get("accounting_ok") is True
            and artifact_payload.get("read_only") is True
            and artifact_payload.get("nvram_modified") is False
            and artifact_payload.get("secrets_read") is False
            and type(artifact_payload.get("writes_performed")) is int
            and artifact_payload.get("writes_performed") == 0
        ):
            ov = artifact_payload.get("overall")
            if rc == 0 and ov == "pass":
                return "pass", None
            if rc == SCAFFOLD_EXIT and ov in ("skipped", "incomplete") and artifact_payload.get("dualboot_authorized") is False:
                return (
                    "skipped:hardware-required",
                    "Dual-boot readiness 10-gate plan validated (unauthorized by default); manifest and hardware certs required",
                )
        return "fail", f"elysian-rpool-dualboot-gate exited {rc} without valid fail-closed report"
    if oracle.name == "elysian-cyrene-bootnext-preflight" and rc == 0:
        try:
            payload = json.loads(stdout)
        except json.JSONDecodeError:
            payload = None
        if (
            isinstance(payload, dict)
            and payload.get("schema") == "elysian-cyrene-bootnext-preflight/v1"
            and payload.get("accounting_ok") is True
            and payload.get("read_only") is True
            and payload.get("nvram_mutated") is False
            and payload.get("primary_esp_untouched") is True
            and type(payload.get("writes_performed")) is int
            and payload.get("writes_performed") == 0
            and type(payload.get("failed")) is int
            and payload.get("failed") == 0
            and isinstance(payload.get("overall"), dict)
            and payload["overall"].get("verdict") == "pass"
        ):
            return "pass", None
        return "fail", "elysian-cyrene-bootnext-preflight exited 0 without valid read-only passing report"
    if oracle.name == "elysian-zfs-torture" and rc == 0:
        try:
            payload = json.loads(stdout)
        except json.JSONDecodeError:
            payload = None
        if (
            isinstance(payload, dict)
            and payload.get("schema") == "elysian-zfs-torture/v1"
            and payload.get("accounting_ok") is True
            and type(payload.get("failed")) is int
            and payload.get("failed") == 0
            and isinstance(payload.get("overall"), dict)
        ):
            ov = payload["overall"].get("verdict")
            if ov == "pass" and type(payload.get("skipped")) is int and payload.get("skipped") == 0:
                return "pass", None
            if ov == "incomplete":
                return (
                    "skipped:hardware-required",
                    f"Synthetic ZFS torture checks passed ({payload.get('passed')}/{payload.get('total')}); OpenZFS live hook skipped",
                )
        return "fail", "elysian-zfs-torture exited 0 without valid torture accounting report"
    if oracle.name == "elysian-scratch-hw-torture":
        if (
            rc == 0
            and isinstance(artifact_payload, dict)
            and artifact_payload.get("schema") == "elysian-scratch-hw-torture/v1"
            and artifact_payload.get("dry_run") is True
            and type(artifact_payload.get("writes_performed")) is int
            and artifact_payload.get("writes_performed") == 0
            and artifact_payload.get("ok") is True
            and artifact_payload.get("argv_errors") == []
        ):
            if artifact_payload.get("scope") == "synthetic-fixture":
                return (
                    "skipped:hardware-required",
                    "Scratch NVMe/USB torture guard self-test passed on synthetic fixtures; dedicated scratch hardware required",
                )
            return "pass", None
        return "fail", f"elysian-scratch-hw-torture exited {rc} without valid dry-run self-test report"
    return classify(oracle, rc, stdout)


def run_oracle(
    oracle: Oracle,
    binary: str,
    timeout: float,
    *,
    artifact_out_dir: Path | None = None,
) -> dict:
    with tempfile.TemporaryDirectory(prefix="elysian-assurance-gate.") as td:
        tmp_out = Path(td) / "out"
        if oracle.json_artifact or oracle.name in ("elysian-zts-runner", "elysian-bpf-oracle", "elysian-cyrene-vm-e2e-soak"):
            # Ensure output parent exists before invoking harnesses that open --out directly.
            tmp_out.mkdir(parents=True, exist_ok=True)
        cmd = [
            binary,
            *(a.replace("{tmp}", str(tmp_out)) for a in oracle.args),
            *_extra_args_for(oracle),
        ]
        start = time.monotonic()
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            return _result(oracle, "fail", None, start, f"timed out after {timeout:g}s", cmd)
        except OSError as err:
            return _result(oracle, "fail", None, start, f"cannot execute: {err}", cmd)

        artifact_payload: dict | None = None
        artifact_path: Path | None = None
        if oracle.json_artifact:
            candidate = tmp_out / oracle.json_artifact
            if candidate.is_file():
                artifact_path = candidate
                try:
                    loaded = json.loads(candidate.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        artifact_payload = loaded
                except (OSError, json.JSONDecodeError):
                    artifact_payload = None

        verdict, detail = _classify_with_artifact(oracle, proc.returncode, proc.stdout, artifact_payload)
        res = _result(oracle, verdict, proc.returncode, start, detail, cmd)
        if artifact_payload is not None and oracle.json_artifact:
            if oracle.name == "elysian-zts-runner":
                summary: dict = {
                    "name": oracle.json_artifact,
                    "schema_version": artifact_payload.get("schema_version"),
                    "openzfs_version": artifact_payload.get("openzfs_version"),
                    "inventory": artifact_payload.get("inventory"),
                    "summary": artifact_payload.get("summary"),
                    "prioritized_gaps": artifact_payload.get("prioritized_gaps", []),
                }
            elif oracle.name in (
                "elysian-stage1-oracle",
                "elysian-stage2-oracle",
                "elysian-oci-oracle",
                "elysian-nested-virt-oracle",
                "elysian-eac-oracle",
                "elysian-libc-oracle",
                "elysian-hw-p16-gen2-oracle",
                "elysian-hw-surface-arm64-oracle",
            ):
                summary = {
                    "name": oracle.json_artifact,
                    "schema": artifact_payload.get("schema"),
                    "mode": artifact_payload.get("mode"),
                    "inventory": artifact_payload.get("inventory"),
                    "summary": artifact_payload.get("summary"),
                    "accounting_ok": artifact_payload.get("accounting_ok"),
                    "overall": artifact_payload.get("overall"),
                    "gaps": artifact_payload.get("gaps", []),
                }
            elif oracle.name == "cyrene-stage1-preflight":
                summary = {
                    "name": oracle.json_artifact,
                    "schema": artifact_payload.get("schema"),
                    "read_only": artifact_payload.get("read_only"),
                    "telemetry_source": artifact_payload.get("telemetry_source"),
                    "checks": artifact_payload.get("checks", []),
                    "overall": artifact_payload.get("overall"),
                }
            elif oracle.name == "elysian-asym-sched-oracle":
                summary = {
                    "name": oracle.json_artifact,
                    "schema": artifact_payload.get("schema"),
                    "mode": artifact_payload.get("mode"),
                    "inventory": artifact_payload.get("inventory"),
                    "summary": artifact_payload.get("summary"),
                    "accounting_ok": artifact_payload.get("accounting_ok"),
                    "overall": artifact_payload.get("overall"),
                    "gaps": artifact_payload.get("gaps", []),
                }
            elif oracle.name == "elysian-net-oracle":
                summary = {
                    "name": oracle.json_artifact,
                    "schema": artifact_payload.get("schema"),
                    "summary": artifact_payload.get("summary"),
                    "overall": artifact_payload.get("overall"),
                    "gaps": artifact_payload.get("gaps", []),
                }
            elif oracle.name == "elysian-bpf-oracle":
                summary = {
                    "name": oracle.json_artifact,
                    "schema": artifact_payload.get("schema"),
                    "mode": artifact_payload.get("mode"),
                    "ratchet_ok": artifact_payload.get("ratchet_ok"),
                    "reasons": artifact_payload.get("reasons", []),
                }
            elif oracle.name == "elysian-zts-live":
                summary = {
                    "name": oracle.json_artifact,
                    "schema": artifact_payload.get("schema"),
                    "openzfs_version": artifact_payload.get("openzfs_version"),
                    "inventory": artifact_payload.get("inventory"),
                    "summary": artifact_payload.get("summary"),
                    "accounting_ok": artifact_payload.get("accounting_ok"),
                    "overall": artifact_payload.get("overall"),
                    "gaps": artifact_payload.get("gaps", []),
                }
            elif oracle.name == "cyrene-stage0-preflight":
                summary = {
                    "name": oracle.json_artifact,
                    "schema": artifact_payload.get("schema"),
                    "checks": artifact_payload.get("checks", []),
                    "overall": artifact_payload.get("overall"),
                }
            elif oracle.name in (
                "elysian-cyrene-vm-e2e-soak",
                "elysian-cuda-p2p-oracle",
                "elysian-thinkpad-p16-oracle",
                "elysian-rpool-dualboot-gate",
            ):
                summary = {
                    "name": oracle.json_artifact,
                    "schema": artifact_payload.get("schema"),
                    "accounting_ok": artifact_payload.get("accounting_ok"),
                    "counts": artifact_payload.get("counts"),
                    "overall": artifact_payload.get("overall"),
                }
            elif oracle.name == "elysian-stage4-bench":
                summary = {
                    "name": oracle.json_artifact,
                    "schema_version": artifact_payload.get("schema_version"),
                    "evidence_kind": artifact_payload.get("evidence_kind"),
                    "all_budgets_ok": artifact_payload.get("all_budgets_ok"),
                    "status": artifact_payload.get("status"),
                    "reason": artifact_payload.get("reason"),
                    "tracking_ref": artifact_payload.get("tracking_ref"),
                }
            elif oracle.name == "elysian-scratch-hw-torture":
                summary = {
                    "name": oracle.json_artifact,
                    "schema": artifact_payload.get("schema"),
                    "mode": artifact_payload.get("mode"),
                    "scope": artifact_payload.get("scope"),
                    "dry_run": artifact_payload.get("dry_run"),
                    "writes_performed": artifact_payload.get("writes_performed"),
                    "ok": artifact_payload.get("ok"),
                    "torture_stages": artifact_payload.get("torture_stages"),
                }
            else:
                summary = {
                    "name": oracle.json_artifact,
                    "schema": artifact_payload.get("schema"),
                    "tiers": artifact_payload.get("tiers"),
                    "overall": artifact_payload.get("overall"),
                    "gaps": artifact_payload.get("gaps", []),
                }
            if artifact_out_dir is not None and artifact_path is not None:
                artifact_out_dir.mkdir(parents=True, exist_ok=True)
                dest = artifact_out_dir / oracle.json_artifact
                shutil.copyfile(artifact_path, dest)
                summary["path"] = str(dest)
            res["artifact"] = summary
        if verdict == "fail":
            res["stderr_tail"] = proc.stderr.splitlines()[-5:]
        return res


def _result(oracle: Oracle, verdict: str, rc: int | None, start: float, detail: str | None, cmd: list[str]) -> dict:
    res: dict = {
        "oracle": oracle.name,
        "verdict": verdict,
        "rc": rc,
        "duration_s": round(time.monotonic() - start, 2),
        "command": cmd,
    }
    if detail:
        res["detail"] = detail
    return res


def overall(results: Sequence[dict]) -> dict:
    counts: dict[str, int] = {"pass": 0, "fail": 0, "scaffold": 0, "skipped": 0}
    for r in results:
        prefix = str(r["verdict"]).split(":", 1)[0]
        if prefix not in counts:
            raise ValueError(f"unknown verdict prefix: {r['verdict']!r}")
        counts[prefix] += 1
    if counts["fail"]:
        verdict = "fail"
    elif counts["pass"] == len(results) and results:
        verdict = "pass"
    else:
        verdict = "incomplete"
    return {"verdict": verdict, "counts": counts, "total": len(results)}


def exit_code(verdict: str) -> int:
    return {"pass": EXIT_PASS, "fail": EXIT_FAIL}.get(verdict, EXIT_INCOMPLETE)


def _ingest_bringup_summary(path: Path | None) -> dict:
    if path is None:
        return {
            "oracle": "elysian-cyrene-live-bringup",
            "verdict": "skipped:hardware-required",
            "rc": None,
            "detail": "No --bringup-summary supplied; pass a validated elysian-cyrene-live-bringup/v1 summary.json",
        }
    import bringup_summary_adapter  # noqa: PLC0415

    return bringup_summary_adapter.ingest_live_bringup_summary(
        path,
        oracle_name="elysian-cyrene-live-bringup",
        missing_as_skipped=False,
    )


def render_markdown(report: Mapping[str, object]) -> str:
    """Render a deterministic Markdown release-readiness table from a gate report."""
    ov = report.get("overall") if isinstance(report.get("overall"), Mapping) else {}
    counts = ov.get("counts") if isinstance(ov.get("counts"), Mapping) else {}
    host = report.get("host") if isinstance(report.get("host"), Mapping) else {}
    lines = [
        "# Elysian Assurance Gate Report",
        "",
        f"- **Schema**: `{report.get('schema', SCHEMA)}`",
        f"- **Overall verdict**: `{ov.get('verdict', 'unknown')}` "
        f"(pass={counts.get('pass', 0)}, fail={counts.get('fail', 0)}, "
        f"scaffold={counts.get('scaffold', 0)}, skipped={counts.get('skipped', 0)}, "
        f"total={ov.get('total', 0)})",
        f"- **Host**: `kvm={host.get('kvm')}`, `x86_64_v4={host.get('x86_64_v4')}`",
        "",
        "| Oracle | Verdict | Exit | Duration (s) | Detail |",
        "| --- | --- | --- | --- | --- |",
    ]
    oracles = report.get("oracles") if isinstance(report.get("oracles"), list) else []
    for entry in oracles:
        if not isinstance(entry, Mapping):
            continue
        name = str(entry.get("oracle", "")).replace("`", "").replace("|", "\\|").replace("\r", " ").replace("\n", " ")
        verdict = str(entry.get("verdict", "")).replace("`", "").replace("|", "\\|").replace("\r", " ").replace("\n", " ")
        rc = "-" if entry.get("rc") is None else str(entry.get("rc"))
        dur = "-" if entry.get("duration_s") is None else f"{entry.get('duration_s')}"
        detail = str(entry.get("detail") or "").replace("|", "\\|").replace("\r", " ").replace("\n", " ")
        lines.append(f"| `{name}` | `{verdict}` | {rc} | {dur} | {detail} |")
    lines.append("")
    return "\n".join(lines)


def run_gate(
    oracles: Sequence[Oracle],
    *,
    only: set[str],
    skip: set[str],
    timeout: float,
    has_kvm: bool,
    has_v4: bool,
    resolve: Callable[[Oracle], str],
    progress: Callable[[str], None] = lambda _msg: None,
    artifact_out_dir: Path | None = None,
    env: Mapping[str, str] | None = None,
    bringup_summary: Path | None = None,
    include_bringup_summary: bool = False,
) -> dict:
    lookup = os.environ if env is None else env
    results = []
    for oracle in oracles:
        excluded = oracle.name in skip or bool(only and oracle.name not in only)
        has_req = not oracle.requires_env or bool(lookup.get(oracle.requires_env))
        reason = skip_reason(oracle, excluded=excluded, has_kvm=has_kvm, has_v4=has_v4, has_required_env=has_req)
        if reason:
            results.append({"oracle": oracle.name, "verdict": f"skipped:{reason}", "rc": None})
            continue
        progress(f"elysian-assurance-gate: running {oracle.name}")
        res = run_oracle(oracle, resolve(oracle), timeout, artifact_out_dir=artifact_out_dir)
        progress(f"elysian-assurance-gate: {oracle.name}: {res['verdict']} ({res['duration_s']}s)")
        results.append(res)
    if include_bringup_summary or bringup_summary is not None:
        results.append(_ingest_bringup_summary(bringup_summary))
    return {
        "schema": SCHEMA,
        "host": {"kvm": has_kvm, "x86_64_v4": has_v4},
        "oracles": results,
        "absent": list(ABSENT),
        "overall": overall(results),
    }


def _positive_finite_timeout(raw: str) -> float:
    try:
        val = float(raw)
    except ValueError as err:
        raise argparse.ArgumentTypeError(f"invalid timeout {raw!r}") from err
    if not math.isfinite(val) or val <= 0.0:
        raise argparse.ArgumentTypeError(f"timeout must be finite and > 0, got {raw!r}")
    return val


def build_parser() -> argparse.ArgumentParser:
    names = [o.name for o in ORACLES]
    ap = argparse.ArgumentParser(prog="elysian-assurance-gate", description=__doc__.splitlines()[0])
    ap.add_argument("--only", action="append", default=[], choices=names, help="Run only this oracle (repeatable)")
    ap.add_argument("--skip", action="append", default=[], choices=names, help="Report this oracle as skipped:excluded")
    ap.add_argument("--timeout", type=_positive_finite_timeout, default=1800.0, help="Per-oracle timeout in seconds (default: 1800)")
    ap.add_argument("--out", default=None, help="Also write the JSON verdict to this path")
    ap.add_argument("--markdown-out", default=None, help="Also write a deterministic Markdown summary to this path")
    ap.add_argument(
        "--bringup-summary",
        default=None,
        help="Path to a validated elysian-cyrene-live-bringup/v1 summary.json to ingest fail-closed",
    )
    ap.add_argument("--list", action="store_true", help="Print the oracle inventory as JSON and exit 0")
    return ap


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.list:
        inventory = [
            {"oracle": o.name, "app": o.app, "args": list(o.args), "kvm": o.kvm, "x86_64_v4": o.x86_64_v4, "scaffold": o.scaffold, "env": o.env}
            for o in ORACLES
        ]
        print(json.dumps({"schema": SCHEMA, "oracles": inventory, "absent": list(ABSENT)}, indent=2))
        return EXIT_PASS

    out_path = Path(args.out) if args.out else None
    bringup_path = Path(args.bringup_summary) if args.bringup_summary else None
    report = run_gate(
        ORACLES,
        only=set(args.only),
        skip=set(args.skip),
        timeout=args.timeout,
        has_kvm=kvm_available(),
        has_v4=x86_64_v4_available(),
        resolve=lambda o: os.environ.get(o.env, o.app),
        progress=lambda msg: print(msg, file=sys.stderr, flush=True),
        artifact_out_dir=out_path.parent if out_path else None,
        bringup_summary=bringup_path,
        include_bringup_summary=not bool(args.only),
    )
    rendered = json.dumps(report, indent=2) + "\n"
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    if args.markdown_out is not None:
        md_path = Path(args.markdown_out)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(render_markdown(report), encoding="utf-8")
    print(rendered, end="")
    return exit_code(report["overall"]["verdict"])


if __name__ == "__main__":
    raise SystemExit(main())
