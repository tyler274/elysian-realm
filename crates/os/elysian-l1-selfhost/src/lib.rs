// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-safe `#![no_std]` (`alloc`) persistent `PhiLia093 -> Elysia` L1
//! `elysia-zfs` root policy, `ro,nosuid,nodev,noexec` cache hardening,
//! `elysian-sovereign-ssh` Ed25519 control-plane validation, and lock-free
//! self-host lifecycle latch (`DAB-1631`, `M34`).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod config;
pub mod state;
mod sync_prim;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use config::{
    ALLOWED_DATASET_PREFIX, CacheMountPolicy, L1ZfsRootConfig, MAX_ED25519_KEY_LEN, MAX_PATH_LEN,
    MIN_SSH_PORT, PhiliaBootEntry, REQUIRED_ASHIFT, SelfhostError, SshControlPlanePolicy,
    is_cache_policy_secure, is_ssh_policy_base_secure, validate_cache_policy, validate_ed25519_key,
    validate_philia_boot_entry, validate_selfhost_spec, validate_ssh_policy, validate_zfs_root,
};
pub use state::{
    AtomicL1SelfhostLatch, LATCH_CONTROL_MASK, LATCH_EPOCH_MASK, LATCH_FAULT_BIT, LATCH_PHILIA_BIT,
    LATCH_READY_BIT, LATCH_SSH_BIT, LATCH_ZFS_BIT, SelfhostLatchSnapshot, pack_selfhost_latch,
    unpack_selfhost_latch,
};
