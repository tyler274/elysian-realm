//! Canonical self-hosted Rust forge, CI, and work-item schema with strict
//! [`untrusted::UntrustedText`] isolation and anti-loop multi-forge mirroring
//! (`DAB-1013`, `DAB-1012`).

#![forbid(unsafe_code)]

pub mod entities;
pub mod reconcile;
pub mod untrusted;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;
