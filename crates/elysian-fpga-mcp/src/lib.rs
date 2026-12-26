//! Pure-safe `#![no_std]` + `alloc` FPGA MCP context server, Zed ACP and
//! Ungate consent policy bridge, and bounded closed-loop timing closure.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod closure;
pub mod policy;
pub mod rpc;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;
