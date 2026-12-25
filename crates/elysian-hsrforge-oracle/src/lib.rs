//! Pure-safe `#![forbid(unsafe_code)]` end-to-end pipeline oracle for
//! `hsrforge` on ElyOS with self-hosted Forge CI (`irontomb` + `ElyLD` +
//! `ElyMalloc`) verification profiles (`DAB-1034`, `[M14.2]`).
//!
//! Modules:
//! - [`catalog`]: deterministic SQLite/SeaORM-schema catalog integrity oracle.
//! - [`cue`]: music cue timing, loop region, and crossfade invariant checker.
//! - [`fictionary`]: iterative cycle-free cross-reference DAG and citation validator.
//! - [`pipeline`]: self-hosted Forge CI build profile validator, lock-free monotonic
//!   stage latch, and deterministic JSON report emitter.
//! - [`fixtures`]: self-contained offline fixtures for CI and regression tests.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod catalog;
pub mod cue;
pub mod fictionary;
pub mod fixtures;
pub mod pipeline;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

#[cfg(all(test, not(loom)))]
mod tests;
