//! Pure-safe `#![no_std]` (`+ alloc`) discrete FPGA dynamic accelerator core
//! broker (`DAB-1434`, Milestone M24.3).
//!
//! Provides capability leasing with checked resource budgets, IOMMU PR/DFX
//! region binding, slot reservation, priority preemption, anti-rollback epoch
//! enforcement, a lock-free single-word slot latch, and honest
//! `[hardware-blocked]` silicon bring-up gates.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod broker;
pub mod capability;
pub mod iommu;
pub mod latch;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use broker::{
    BROKER_HARDWARE_GATES, BrokerError, BrokerSlotState, FpgaBroker, HardwareGateEntry,
    HardwareGateStatus, MAX_BROKER_SLOTS,
};
pub use capability::{
    AccelCoreKind, BrokerTransportKind, CapabilityLease, CoreCapability, FabricBudget,
    MAX_ACTIVE_LEASES, MAX_LEASE_TICKS,
};
pub use iommu::{
    BROKER_POISON_ADDR_32, BROKER_POISON_ADDR_64, IommuBinding, PR_REGION_PAGE_SIZE,
    ranges_overlap, validate_iova_range,
};
pub use latch::{
    AtomicBrokerSlotLatch, BROKER_EPOCH_SHIFT, BROKER_STATE_MASK, BrokerLatchError,
    BrokerLatchState, MAX_BROKER_EPOCH, pack_broker_word, unpack_broker_word,
};
