// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Independent Purple-Team security auditor for Milestone M36 (`DAB-1678`,
//! `DAB-1213`): DRM atomic/VRR/HDR/syncobj timelines, Wine/Proton
//! `futex_waitv`/`NTSync`/KVM MMIO decode, RT-Audio lock-free ring/quantum
//! bounds, and `M33`-`M35` audit finding closure.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod drm_audit;
pub mod gaming_kvm_audit;
pub mod hardening_closure;
pub mod latch;
pub mod rt_audio_audit;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use drm_audit::{
    MAX_ATOMIC_PLANES, MAX_SYNCOBJ_POINT, is_atomic_commit_safe, is_syncobj_timeline_monotonic,
    is_vrr_range_safe,
};
pub use gaming_kvm_audit::{
    FUTEX_WAITV_MAX, NTSYNC_MAX_BATCH, is_futex_waitv_safe, is_mmio_ioeventfd_safe,
    is_ntsync_batch_safe,
};
pub use hardening_closure::{
    MAX_ZFS_GEN, is_http_429_status, is_pool_allowed_ci, is_zfs_gens_bounded,
};
pub use latch::{AtomicM36AuditLatch, M36_SEALED_CLEAN_BIT, M36_VIOLATION_TRIPPED_BIT};
pub use rt_audio_audit::{MAX_QUANTUM_MICROS, is_audio_quantum_sub2ms, is_spsc_ring_safe};
