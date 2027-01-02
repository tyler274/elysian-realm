#!/usr/bin/env python3
"""Enforce repository ownership boundaries for crates in elysian-realm (DAB-769).

All kernel, bootloader, linker, and allocator specs and proofs belong in their
owning repository alongside the implementation code (for example Elysia,
PhiLia093, ElyLD, or ElyMalloc).

This check maintains a shrink-only allowlist of the 18 legacy kernel-domain
crates still awaiting migration to their owning repositories in waves 48B/48C.
It fails CI if:
1. The legacy allowlist grows above ``MAX_LEGACY_KERNEL_CRATES``.
2. Any new unclassified crate is added under ``crates/``.
3. A migrated legacy crate was deleted without shrinking ``LEGACY_KERNEL_CRATES``.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Shrink-only ceiling. Lower this number whenever a migration PR removes crates.
MAX_LEGACY_KERNEL_CRATES = 0

# Explicit allowlist of legacy kernel-domain crates awaiting migration (48B/48C).
LEGACY_KERNEL_CRATES: frozenset[str] = frozenset()

# Umbrella, userspace, tooling, GPU, packaging, and documentation crates owned here.
ALLOWED_REALM_CRATES: frozenset[str] = frozenset(
    {
        "elygit",
        "elygit-core",
        "elygit-merge",
        "elygit-tap-harness",
        "elygit-transport",
        "elynix",
        "elynix-cargo-cas",
        "elysian-acp-agent",
        "elysian-aarch64-model",
        "elysian-agent-guardrails",
        "elysian-agent-sandbox",
        "elysian-ai-copilot",
        "elysian-antt-bridge",
        "elysian-app-corpus",
        "elysian-app-corpus-oracle",
        "elysian-assurance-gate",
        "elysian-audio-session",
        "elysian-bench-suite",
        "elysian-book-audiobook",
        "elysian-book-citations",
        "elysian-book-director",
        "elysian-book-render",
        "elysian-book-web-reader",
        "elysian-bpf-oracle",
        "elysian-browser-compat-oracle",
        "elysian-bt-macho",
        "elysian-companion-oracle",
        "elysian-cri-runtime",
        "elysian-cubin-elf",
        "elysian-cuda-ecosystem",
        "elysian-cuda-ml-abi",
        "elysian-cuda-ml-libs",
        "elysian-cuda-p2p-oracle",
        "elysian-cuda-v2-audit",
        "elysian-cuda-vk",
        "elysian-cuda-vk-core",
        "elysian-cutover-gate",
        "elysian-cutover-preflight",
        "elysian-degraded-soak",
        "elysian-dev-env",
        "elysian-dev-qa",
        "elysian-dm",
        "elysian-dogfood-harness",
        "elysian-dogfood-telemetry",
        "elysian-drm-kms",
        "elysian-dx12-runtime",
        "elysian-e2e-deploy-oracle",
        "elysian-eda-ir",
        "elysian-eda-lsp",
        "elysian-eda-view",
        "elysian-fault-lab",
        "elysian-fc-ext",
        "elysian-firstparty-gpu-conformance",
        "elysian-forge-audit",
        "elysian-forge-ci",
        "elysian-forge-git",
        "elysian-forge-mirror",
        "elysian-forge-schema",
        "elysian-fpga-amd",
        "elysian-fpga-broker",
        "elysian-fpga-db",
        "elysian-fpga-eda-audit",
        "elysian-fpga-eda-bench",
        "elysian-fpga-emerging",
        "elysian-fpga-lattice-intel",
        "elysian-fpga-mcp",
        "elysian-hotswap-audit",
        "elysian-hsrforge-oracle",
        "elysian-gds-llm-oracle",
        "elysian-greeter",
        "elysian-hotswap-bench",
        "elysian-hoyoverse-oracle",
        "elysian-gpu-compat-oracle",
        "elysian-gpu-conformance",
        "elysian-hw-dbg",
        "elysian-hw-formal",
        "elysian-hw-profiles",
        "elysian-init",
        "elysian-install-gui",
        "elysian-jack-shim",
        "elysian-journald",
        "elysian-kwin",
        "elysian-l1-ci-runner",
        "elysian-l1-dogfood",
        "elysian-l1-selfhost",
        "elysian-l1-zfs-provision",
        "elysian-libc-oracle",
        "elysian-libjack-abi",
        "elysian-libnss-systemd-abi",
        "elysian-libpipewire-abi",
        "elysian-libsystemd-abi",
        "elysian-libudev-abi",
        "elysian-llm-router",
        "elysian-logind",
        "elysian-machine-cert",
        "elysian-metal-runtime",
        "elysian-milestone-audits",
        "elysian-media-verify",
        "elysian-multihop-vfio",
        "elysian-nested-overhead-bench",
        "elysian-nested-virt-oracle",
        "elysian-nfs-rdma-harness",
        "elysian-oci-oracle",
        "elysian-openssl-abi",
        "elysian-oracle",
        "elysian-onnx-cuda-conformance",
        "elysian-pam-systemd-abi",
        "elysian-pipewire-daemon",
        "elysian-pipewire-graph",
        "elysian-pipewire-proto",
        "elysian-pnr-dfx",
        "elysian-pnr-place",
        "elysian-pnr-route",
        "elysian-pnr-sta-audit",
        "elysian-pnr-sta-bench",
        "elysian-probe",
        "elysian-proof-referee",
        "elysian-pw-alsa",
        "elysian-pw-cli",
        "elysian-pw-pulse",
        "elysian-pytorch-cuda-conformance",
        "elysian-rattle-target",
        "elysian-recovery-ctl",
        "elysian-release-guard",
        "elysian-relibc",
        "elysian-relibc-verify",
        "elysian-riscv64-model",
        "elysian-rt-audio",
        "elysian-rtm-fuzz",
        "elysian-sandbox-policy",
        "elysian-sass-audit",
        "elysian-sass-decode",
        "elysian-sass-ir",
        "elysian-sass-lift",
        "elysian-sass-lifter",
        "elysian-sass-opt",
        "elysian-sim",
        "elysian-simpipe-oracle",
        "elysian-skydive-a11y",
        "elysian-skydive-overlay",
        "elysian-sovereign-ssh",
        "elysian-sta",
        "elysian-stage4-bench",
        "elysian-storage-bridge-audit",
        "elysian-subhost-audit",
        "elysian-subhost-ctl",
        "elysian-subhost-mcp",
        "elysian-sv",
        "elysian-synth",
        "elysian-sys",
        "elysian-sysdaemons",
        "elysian-systemd-audit",
        "elysian-systemd-cli",
        "elysian-systemd-client",
        "elysian-systemd-core",
        "elysian-systemd-nss-pam",
        "elysian-systemd-oracle",
        "elysian-udevd",
        "elysian-uefi-model",
        "elysian-uname",
        "elysian-unsafe-audit",
        "elysian-upstream-watch",
        "elysian-uutils-conformance",
        "elysian-vgsp-audit",
        "elysian-vgsp-ctl",
        "elysian-vhdl",
        "elysian-vk-compositor",
        "elysian-vk-hw-accel",
        "elysian-vmm",
        "elysian-vmm-faultblk",
        "elysian-vmm-nvme",
        "elysian-vmm-parity",
        "elysian-vmm-seedfat",
        "elysian-vmm-usernet",
        "elysian-wayland-core",
        "elysian-vodka-check",
        "elysian-win-abi",
        "elysian-win-gdk-audit",
        "elysian-win-gdk-oracle",
        "elysian-xdg-portal",
        "elysian-win-io-haptics",
        "elysian-x86-model-oracle",
        "elysian-zed-fpga",
        "elysian-zfs-delegate",
        "elysian-zluda-oracle",
        "elysian-zpool-compat",
        "xtask",
    }
)


DOMAIN_DIRS: frozenset[str] = frozenset(
    {
        "os",
        "audio",
        "virt",
        "gpu",
        "compat",
        "formal",
        "build",
        "eda",
        "desktop",
        "storage",
    }
)


def check_ownership(
    repo_root: Path,
    *,
    legacy: frozenset[str] = LEGACY_KERNEL_CRATES,
    allowed: frozenset[str] = ALLOWED_REALM_CRATES,
    max_legacy: int = MAX_LEGACY_KERNEL_CRATES,
) -> tuple[list[str], dict[str, int]]:
    """Validate crates/ ownership boundaries. Returns (errors, stats)."""
    errors: list[str] = []
    stats = {
        "crates_on_disk": 0,
        "legacy_remaining": 0,
        "max_legacy": max_legacy,
    }

    overlap = sorted(legacy & allowed)
    if overlap:
        errors.append(f"crates listed in both legacy and allowed sets: {overlap}")

    if len(legacy) > max_legacy:
        errors.append(
            f"LEGACY_KERNEL_CRATES size {len(legacy)} exceeds shrink-only ceiling {max_legacy}"
        )

    crates_dir = repo_root / "crates"
    if not crates_dir.is_dir():
        return ([f"missing crates/ directory under {repo_root}"], stats)

    on_disk: set[str] = set()
    # Handle 2-level domain directories (`crates/<domain>/<crate>`) as well as
    # root-level crates (`crates/xtask`) and legacy 1-level test fixtures.
    for p in crates_dir.iterdir():
        if not p.is_dir() or p.name.startswith("."):
            continue
        if p.name in DOMAIN_DIRS and not (p / "Cargo.toml").is_file():
            for q in p.iterdir():
                if q.is_dir() and not q.name.startswith("."):
                    on_disk.add(q.name)
        else:
            on_disk.add(p.name)

    stats["crates_on_disk"] = len(on_disk)
    legacy_present = on_disk & legacy
    stats["legacy_remaining"] = len(legacy_present)

    unknown = sorted(on_disk - legacy - allowed)
    if unknown:
        errors.append(
            "unclassified crate(s) in elysian-realm/crates/ (kernel-domain crates belong in "
            f"their owning repo such as Elysia, PhiLia093, ElyLD, or ElyMalloc): {unknown}"
        )

    stale_legacy = sorted(legacy - on_disk)
    if stale_legacy:
        errors.append(
            "migrated legacy crate(s) removed from disk; shrink LEGACY_KERNEL_CRATES and "
            f"MAX_LEGACY_KERNEL_CRATES accordingly: {stale_legacy}"
        )

    return errors, stats


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check elysian-realm crate ownership boundaries.")
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root directory.",
    )
    args = parser.parse_args(argv)
    errors, stats = check_ownership(args.repo_root.resolve())
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(
            f"repo-ownership: FAILED ({len(errors)} error(s), "
            f"crates={stats['crates_on_disk']}, legacy={stats['legacy_remaining']}/{stats['max_legacy']})",
            file=sys.stderr,
        )
        return 1
    print(
        f"repo-ownership: OK (crates={stats['crates_on_disk']}, "
        f"legacy_remaining={stats['legacy_remaining']}/{stats['max_legacy']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
