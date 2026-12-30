//! Pure-safe `#![no_std]` (`+ alloc`) adversarial hotplug chaos auditor and
//! `uutils` / `fallbackToGnu` security-policy gate (`DAB-1430`, `M23.3`,
//! `DAB-1213`).
//!
//! Composes directly with [`elysian_fault_lab`] for nested `L1`/`L2` DMA
//! isolation, MMIO poison injection checks, power-cut replay monotonicity, and
//! epoch-tagged fault campaign budgets.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod latch;
pub mod policy;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use elysian_fault_lab::{
    AtomicFaultCampaign, CampaignPhase, FaultKind, FaultLabError, MMIO_POISON_32, MMIO_POISON_64,
    NestedL2FaultPlan, PowerCutPoint, evaluate_mmio_fault_injection, validate_power_cut_replay,
};
pub use latch::{
    AtomicHotswapLatch, LATCH_DMA_ACTIVE, LATCH_IOMMU_REVOKED, LATCH_POISONED, LATCH_QUIESCING,
};
pub use policy::{
    ChaosAuditOutcome, ChaosScenarioKind, HotswapAuditDeny, MAX_HOTPLUG_IRQ_STORM_RATE,
    MIN_ONLINE_CPUS, audit_cpu_offline_gate, audit_dma_reuse_gate, audit_irq_storm,
    audit_mmio_poison_u32, audit_mmio_poison_u64, audit_path_env_entry, audit_uutils_fallback_path,
    run_hotswap_chaos_audit,
};
