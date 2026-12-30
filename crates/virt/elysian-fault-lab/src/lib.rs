//! Pure-safe `#![no_std]` (`+ alloc`) nested `L1`/`L2` fault-injection lab
//! (`DAB-1476`, `M28.2`, `DAB-1213`).
//!
//! Composes directly with [`elysian_nested_virt_oracle`] for capability
//! negotiation, nested MMIO poison checks, and `L0`/`L1`/`L2` DMA disjointness.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod blkdebug;
pub mod budget;
pub mod scenario;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use blkdebug::{
    BlkdebugOp, BlkdebugRule, FaultLabError, MAX_BLKDEBUG_RULES, MAX_ERRNO, MAX_PROBABILITY_BPS,
    VM_DISK_PREFIX, should_inject_fault, validate_blkdebug_rule, validate_vm_disk_path,
};
pub use budget::{AtomicFaultCampaign, CampaignPhase, MAX_CAMPAIGN_EPOCH, MAX_FAULT_BUDGET};
pub use elysian_nested_virt_oracle::{
    AtomicL2VcpuLatch, GuestAuditVerdict, GuestOsKind, GuestProfile, HypervisorBackend,
    L2VcpuState, MAX_NESTED_DEPTH, MMIO_POISON_32, MMIO_POISON_64, NestedCaps, OracleError,
    PAGE_SIZE_BYTES, PhysRange, check_l1_l2_dma_isolation, check_nested_mmio_read_u32,
    check_nested_mmio_read_u64, negotiate_l2_caps, validate_guest_profile,
};
pub use scenario::{
    FaultKind, MAX_FAULT_STEPS, NestedL2FaultPlan, PowerCutPoint, evaluate_mmio_fault_injection,
    validate_power_cut_replay,
};
