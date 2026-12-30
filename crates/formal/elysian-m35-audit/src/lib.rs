// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-safe `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]` Purple-Team
//! security auditor for Milestone M35 (`94A`-`94D`, `DAB-1651`, `DAB-1213`).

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
    FULL_PASS_BPS, MAX_BOOT_SLOT, MAX_BURST_SIZE, MAX_CONCURRENT_JOBS, MAX_JOB_TIMEOUT_SECS,
    MAX_LINK_FLAPS, MAX_RETRY_AFTER_SECS, MAX_STDERR_SCAN_BYTES, MAX_TOKEN_LEN, MAX_ZFS_GEN,
    MIN_TOKEN_LEN, check_bootnext_dry_run_safe, check_burst_and_retry_safe,
    check_ci_dataset_strict, check_ci_ro_cache_path_safe, check_cutover_pool_ci_safe,
    check_in_memory_token_safe, check_link_flap_fenced, check_oom_quota_fail_closed,
    check_secure_boot_and_quote_safe, check_soak_non_regressing, check_zfs_gen_both_bounded,
};
pub use latch::{AtomicM35AuditLatch, pack_m35_latch, unpack_m35_latch};
