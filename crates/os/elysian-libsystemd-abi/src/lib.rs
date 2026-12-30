//! Clean-room version-scripted `libsystemd.so.0` C-ABI facade wrapping
//! `elysian-systemd-client` (`DAB-2004` / `DAB-3409`, Milestones `M47.4` / `M49.2`).
//!
//! Pure-safe handle management, `sd_id128`, and runtime state live in
//! [`core`] and [`id128`] (`#[forbid(unsafe_code)]`). Isolated C-ABI entry
//! points live in [`ffi`].

#![deny(unsafe_code)]
#![warn(missing_docs)]

pub mod core;
pub mod id128;

#[allow(unsafe_code)]
pub mod ffi;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;
