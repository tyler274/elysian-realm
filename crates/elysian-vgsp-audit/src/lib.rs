//! Pure-safe `#![no_std]` Purple-Team security auditor for Milestone M40
//! (`DAB-1834`, `DAB-1213`).
//!
//! Models adversarial invariants across merged Tracks `99A` (`Elysia#209`,
//! `6075249b`), `99B` (`Elysia#210`, `6efc7e5d`), `99C` (`Elysia#211`,
//! `89d1e48c`), and `99D` (`er#378`, `893c2e8c`).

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
    M40_BAR0_MAX_OFFSET, M40_BAR0_READONLY_END, M40_GMMU_PTE_PRESENT, M40_GMMU_PTE_VALID_MASK,
    M40_GMMU_PTE_WRITABLE, M40_PCI_CLASS_DISPLAY, M40_PCI_CLASS_MASS_STORAGE,
    M40_PCI_DEV_NVME_PRIMARY, M40_PCI_DEV_NVME_SECONDARY, M40_PCI_DEV_RTX4090_AUDIO,
    M40_PCI_DEV_RTX4090_GPU, M40_PCI_VENDOR_NVIDIA, M40_PCI_VENDOR_SAMSUNG, M40_RPC_HEADER_BYTES,
    M40_RPC_MAGIC, M40_RPC_MAX_ALLOW_ID, M40_RPC_MAX_PAYLOAD_BYTES, M40_RPC_VERSION,
    M40_VRAM_4G_BYTES, M40_VRAM_8G_BYTES, M40_VRAM_12G_BYTES, M40_VRAM_PAGE_BYTES, M40AuditError,
    check_bar0_and_bar1_bounds, check_gmmu_pte_strict, check_guest_handle_uniform_err,
    check_mdev_attach_strict, check_rpc_frame_and_allowlist, check_tsg_charge_running_only,
    check_vram_disjoint_and_scrubbed, check_zero_gpl2_provenance,
};
pub use latch::{AtomicVgspAuditLatch, M40_EPOCH_SHIFT, M40_FAULT_BIT, M40_MAX_EPOCH};
