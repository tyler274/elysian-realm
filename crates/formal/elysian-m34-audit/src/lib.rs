// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Independent Purple-Team security auditor for Milestone M34 (`DAB-1635`,
//! `DAB-1213`): dual-Elysia multi-hop VFIO passthrough, nested AMD-Vi vIOMMU
//! revocation, M28.6 host-storage denylist bypass resistance, and L1
//! `PhiLia093 -> Elysia` control-plane isolation.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod control_plane;
pub mod denylist_bypass;
pub mod latch;
pub mod viommu_escape;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use control_plane::{
    ALLOWED_DATASET_PREFIX, MIN_SSH_PORT, REQUIRED_ASHIFT, is_cache_policy_hardened,
    is_l1_control_plane_safe, is_plain_ed25519_key_header, is_zfs_dataset_confined,
};
pub use denylist_bypass::{
    DENIED_PCI_980_PRO, DENIED_PCI_990_PRO, SAMSUNG_VENDOR_ID, is_boot_mount_bypass_free,
    is_dual_hop_device_allowed, is_rpool_reference, normalize_posix_path_bytes,
};
pub use latch::{AtomicM34AuditLatch, M34_SEALED_CLEAN_BIT, M34_VIOLATION_TRIPPED_BIT};
pub use viommu_escape::{
    IOVA_MAX_ADDR, IOVA_PAGE_SIZE, MMIO_POISON_32, MMIO_POISON_64, VIOMMU_MAX_SLOTS,
    is_iova_escape_free, is_restore_gate_complete, is_revocation_order_valid,
};
