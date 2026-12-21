//! Pure-Rust `#![no_std]` `#![forbid(unsafe_code)]` `elysian-relibc` ABI v1
//! bring-up crate for the Elysian Realm OS stack (`DAB-613`, `DAB-614`).
//!
//! Aligns byte-for-byte with `[relibc_contract]` in
//! `nix/profiles/zero-c-eyra.toml` (`required_symbols = 17`, `abi_version = 1`,
//! `zero_c = true`, `static = true`) and emits conformance reports targeting
//! `.#elysian-libc-oracle`.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod abi;
pub mod alloc_hook;
pub mod conformance;
pub mod pthread_futex;

#[cfg(all(test, loom))]
mod loom_tests;

#[cfg(kani)]
mod kani_proofs;
