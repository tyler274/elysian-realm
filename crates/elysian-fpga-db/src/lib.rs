//! Canonical FPGA device database schema, [`backend::FpgaVendorBackend`] trait,
//! bounded FASM parser/emitter, and CRC-32C / SEC-DED verification primitives
//! (`DAB-1445`, Milestone M27.1).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod backend;
pub mod crc_ecc;
pub mod fasm;
pub mod schema;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;
