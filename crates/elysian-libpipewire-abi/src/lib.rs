//! Clean-room pure-Rust `libpipewire-0.3.so.0` C-ABI facade and `libspa-0.2`
//! layout contracts (`DAB-1694`, Milestone M38.1).

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

pub mod core;
pub mod ffi;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;

pub use crate::core::{
    ABI_EPOCH_STEP, ABI_FAULT_BIT, ABI_INIT_BIT, ABI_PROP_MAX_BYTES, ABI_PROP_MAX_ENTRIES,
    AtomicAbiLatch, LIBPIPEWIRE_SONAME, LIBSPA_ABI_VERSION, MAX_ABI_HANDLES, PwAbiError,
    PwAbiRuntime, PwProperties, SpaHook, SpaInterface, SpaPodHeader,
};
