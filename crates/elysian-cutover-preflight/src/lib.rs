//! Pure-safe `#![no_std]` + `alloc` zero-mutation 3-device cutover pre-flight
//! verifier for PhiLia093 Secure Boot, single-shot `BootNext`, and ZFS
//! `org.elysian:gen` rollback invariants.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod policy;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;
