//! Pure-safe offline AI LiveUSB co-pilot for Elysian Realm (`DAB-721`).
//!
//! Enforces `#![forbid(unsafe_code)]`, zero external crate dependencies, and a
//! fail-closed user-confirmation state machine guarding every mutating local
//! tool (`mcp-nixos`, `elysian-rebuild`, `elysian-zfs-rollback`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod accessibility;
pub mod inference;
pub mod markup;
pub mod omnivoice;
pub mod policy;
pub mod qwen3_tts;
pub mod tts;
pub mod tts_bench;
pub mod tts_registry;
pub mod voice_daemon;

#[cfg(kani)]
mod kani_proofs;
