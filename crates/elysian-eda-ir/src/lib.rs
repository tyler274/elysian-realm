//! Pure-safe `#![no_std]` (`+ alloc`) unified typed RTLIR for Elysia's
//! clean-room SystemVerilog (`elysian-sv`) and VHDL (`elysian-vhdl`) frontends.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod diag;
pub mod ir;
pub mod limits;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;
