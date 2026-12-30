//! Independent Purple-Team security auditor for Milestone M32 live
//! nested-SVM `L2 -> L1 -> Host` escape surfaces (`DAB-1580`, `DAB-1213`).

pub mod auth_isolation;
pub mod denylist;
pub mod latch;
pub mod virtiofs_ro;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;
