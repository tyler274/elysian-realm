//! Pure-safe `#![no_std]` / `#![forbid(unsafe_code)]` oracle for eBPF, Rex,
//! and proof-carrying-code (PCC) safe-Rust verifier assurance (`DAB-470`).
//!
//! Modules:
//! - [`conformance`]: `selftests/bpf`, `libbpf`, `scx`, and `aya` conformance matrix.
//! - [`pcc`]: Rex/PCC certificate and FIPS 204 ML-DSA post-quantum envelope validator.
//! - [`ledger`]: differential verifier soundness ledger and lock-free
//!   [`ledger::AtomicSoundnessLedger`] with absorbing false-accept latching.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod conformance;
pub mod ledger;
pub mod pcc;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

#[cfg(all(test, not(loom)))]
mod tests;
