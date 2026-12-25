//! Pure-safe `#![no_std]` (`+ alloc`) multi-hypervisor and multi-OS nested
//! virtualization (`L0 -> L1 -> L2`) matrix oracle (`DAB-608`, `M8.5`).
//!
//! Covers:
//! - [`matrix`]: `AMD SVM`, `Intel VMX`, and `ARM64 NV2` capability negotiation.
//! - [`guest_os`]: `Elysia`, `Linux`, `Windows/VBS`, and `FreeBSD` profile validation.
//! - [`hw_isolation`]: Nested MMIO poison (`0xFFFF_FFFF` / `0xFFFF_FFFF_FFFF_FFFF`)
//!   rejection and `L0`/`L1`/`L2` DMA disjointness (`DAB-1213`).
//! - [`vcpu_latch`]: Lock-free single-word epoch-tagged L2 vCPU state tracker.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod guest_os;
pub mod hw_isolation;
pub mod matrix;
pub mod vcpu_latch;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use guest_os::{GuestAuditVerdict, GuestOsKind, GuestProfile, validate_guest_profile};
pub use hw_isolation::{
    MMIO_POISON_32, MMIO_POISON_64, PAGE_SIZE_BYTES, PhysRange, check_l1_l2_dma_isolation,
    check_nested_mmio_read_u32, check_nested_mmio_read_u64,
};
pub use matrix::{HypervisorBackend, MAX_NESTED_DEPTH, NestedCaps, OracleError, negotiate_l2_caps};
pub use vcpu_latch::{AtomicL2VcpuLatch, L2VcpuState};
