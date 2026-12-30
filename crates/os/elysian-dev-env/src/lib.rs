//! Clean-room pure-safe policy and CLI library for Elysian developer environments.
//!
//! Covers passphrase-encrypted ED25519 SSH key provisioning, Polkit helper
//! pinning, M28.6 storage denylist checks, L0/L1 orchestration commands, and
//! L1-driven L2+ chaos runner invocation (`DAB-1846`, `M45.2`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod boot_update;
pub mod commands;
pub mod latch;
pub mod log_collector;
pub mod policy;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;
