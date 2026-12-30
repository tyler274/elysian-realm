//! Pure-safe Zen 5 benchmark primitives for Wave 85 `M25`/`M26` EDA stages:
//! 4-state simulation, combinational LEC miter, placement legality, routing
//! DRC, MCMM STA slack propagation, and PR/DFX frame isolation.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod pnr_bench;
pub mod sim_sta_bench;
pub mod stats;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;
