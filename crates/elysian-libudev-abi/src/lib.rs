//! Clean-room `libudev.so.1` (`LIBUDEV_183+`) C-ABI facade (`cdylib` + `rlib`)
//! wrapping `elysian-udevd` (`DAB-2003`, Milestone M47.3).

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

#[forbid(unsafe_code)]
pub mod core;
#[allow(unsafe_code)]
pub mod ffi;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;

pub use crate::core::{
    ABI_EPOCH_STEP, ABI_FAULT_BIT, ABI_INIT_BIT, AtomicAbiLatch, GLOBAL_RUNTIME, HandleKind,
    LIBUDEV_SONAME, MAX_ARENA_STRINGS, MAX_CSTR_BYTES, MAX_HANDLES, UdevAbiError, UdevAbiRuntime,
};
