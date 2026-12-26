//! Clean-room `libjack.so.0` C-ABI facade (`cdylib` + `rlib`) wrapping
//! `elysian-jack-shim` with integer handle IDs, null checks, `catch_unwind`,
//! and zero `unsafe { ... }` blocks.

#![deny(unsafe_code)]
#![warn(missing_docs)]

pub mod core;
#[allow(unsafe_code)]
pub mod ffi;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;
