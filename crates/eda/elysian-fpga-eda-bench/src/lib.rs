//! Pure-safe Zen 5 benchmark primitives for FPGA PR broker framing,
//! accelerator descriptor vs CPU fallback latency, and clean-room AIG
//! strashing (`DAB-1434`, `DAB-1435`, `DAB-1437`, `DAB-1438`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod broker_bench;
pub mod eda_bench;
pub mod stats;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;
