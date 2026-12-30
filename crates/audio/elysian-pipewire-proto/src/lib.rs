//! Clean-room `#![no_std]` + `alloc` PipeWire `protocol-native` framing,
//! bounded recursive SPA-Pod codec, `SCM_RIGHTS` FD-slot accounting, and
//! proxy ID table with lock-free absorbing [`proxy::AtomicProtoLatch`].

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod header;
pub mod pod;
pub mod proxy;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;
