//! Pure-safe offline AI LiveUSB co-pilot for Elysian Realm (`DAB-721`).
//!
//! Enforces `#![forbid(unsafe_code)]`, zero external crate dependencies, and a
//! fail-closed user-confirmation state machine guarding every mutating local
//! tool (`mcp-nixos`, `elysian-rebuild`, `elysian-zfs-rollback`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod accessibility;
pub mod inference;
pub mod policy;
pub mod tts;

#[cfg(kani)]
mod kani_proofs;
