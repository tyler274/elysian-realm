# elysian-hotswap-audit

Pure-safe `#![no_std]` (`+ alloc`, `#![forbid(unsafe_code)]`) adversarial
Purple-Team hotplug chaos auditor (`DAB-1430`, `M23.3`, `DAB-1213`) composing
directly with `elysian-fault-lab`.

## What it provides

- `policy`: pure fail-closed policy kernels for:
  - Surprise-pull mid-DMA buffer-reuse gating (`IOMMU` unmap + `IOTLB` flush
    barrier before buffer reuse).
  - PCIe `0xFFFF_FFFF` / `0xFFFF_FFFF_FFFF_FFFF` MMIO poison detection (delegating
    to `elysian-fault-lab::evaluate_mmio_fault_injection`).
  - Interrupt-storm masking enforcement during device removal.
  - CPU hot-remove safety gates (last-CPU protection, pending IPI, active RCU
    grace period, runqueue drain).
  - `uutils` / `fallbackToGnu` Nix-store-only fallback and `PATH`-entry safety
    checks blocking symlinks, traversal, control bytes, and writable temp dirs.
  - Deterministic chaos campaign runner (`run_hotswap_chaos_audit`) composing
    with `elysian-fault-lab::{AtomicFaultCampaign, FaultKind, NestedL2FaultPlan}`.
- `latch`: single-word lock-free `AtomicHotswapLatch` with strictly absorbing
  poison bit (`POISON_LATCHED`) and `#[cfg(all(test, loom))]` DPOR tests.
- `kani_proofs`: 6 zero-`kani::assume` CBMC harnesses.

## Verification

- Verus standalone: `formal/verus/w83c_hotswap_chaos_audit.rs`
- Proof manifest: `formal/proof-manifest.d/w83c-hotswap-audit.toml`
- Security audit doc: `docs/security/m23-hotswap-and-uutils-audit.md`
