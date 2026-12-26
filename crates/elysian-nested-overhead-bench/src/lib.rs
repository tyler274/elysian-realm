//! Pure-safe Zen 5 L0 vs L1 vs L2 nested-SVM overhead benchmark primitives
//! and `DAB-638` blocker classification helpers (`DAB-1581`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod bench;
pub mod stats;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;
