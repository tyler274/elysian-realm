//! Pure-safe `#![no_std]` Purple-Team security auditor for Milestone M39
//! (`DAB-1721`, `DAB-1213`).
//!
//! Models adversarial invariants across merged Tracks `98A` (`Elysia#206`,
//! `3f93178e`), `98B` (`er#370`), `98C` (`er#372`), `98D` (`er#371`), and
//! `98E` (`er#374`).

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod checks;
pub mod latch;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use checks::{
    M39_DIRECTSTORAGE_DMA_ALIGN, M39_DIRECTSTORAGE_MAX_QUEUE, M39_DUALSENSE_INPUT_BYTES,
    M39_DUALSENSE_MAX_QUEUE, M39_DUALSENSE_MAX_TRIGGER_MODE, M39_DUALSENSE_OUTPUT_BYTES,
    M39_HDR10_MAX_NITS, M39_IOCP_MAX_CONCURRENCY, M39_IOCP_MAX_ENTRIES, M39_KERNEL_VA_BASE_48,
    M39_MAX_PLACEHOLDER_BYTES, M39_MAX_PLACEHOLDER_REGIONS, M39_MAX_VEH_NESTED_DEPTH,
    M39_MAX_WRITE_WATCH_PAGES, M39_SRWLOCK_MAX_SPIN_ITERS, M39_TEB_ALIGN, M39_USER_VA_LIMIT_48,
    M39_VEH_USER_RFLAGS_MASK, M39_VRR_MAX_PERIOD_NS, M39_VRR_MIN_PERIOD_NS, M39AuditError,
    check_case_insensitive_confined_path, check_directstorage_iommu_and_denylist,
    check_dual_gs_swapgs_isolation, check_dualsense_hidraw_report, check_fast_veh_restore_strict,
    check_mode2_protected_root_denied, check_placeholder_quota_and_user_va,
    check_zero_gpl_license_hits,
};
pub use latch::{AtomicWinGdkAuditLatch, M39_EPOCH_SHIFT, M39_FAULT_BIT, M39_MAX_EPOCH};
