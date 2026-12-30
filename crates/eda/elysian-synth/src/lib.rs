//! Clean-room pure-Rust `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]`
//! RTL synthesis, AIG/MIG optimization, and FPGA technology mapping engine
//! (`DAB-1438`, Milestone M25.2).
//!
//! - [`ir_bridge`]: Self-contained IR bridge types and [`ir_bridge::SynthInputIr`]
//!   trait decoupled from frontend crates.
//! - [`aig`]: Strashed AIG/MIG representation, constant propagation, DCE,
//!   balanced-tree rewriting, truth-table equivalence verification, and lock-free
//!   [`aig::AtomicSynthStats`].
//! - [`techmap`]: `K`-LUT (`2..=6`) cut-based mapping, `DSP48E2` MAC inference,
//!   `BRAM` inference, deterministic netlist emission, and mapped equivalence checks.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod aig;
pub mod ir_bridge;
pub mod techmap;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;
