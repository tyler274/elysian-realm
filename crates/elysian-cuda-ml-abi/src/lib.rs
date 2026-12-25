//! 100% pure-Rust `cdylib` C-ABI facade for the 8 clean-room CUDA math/ML
//! libraries (`DAB-1108`, `DAB-1081`).
//!
//! All `unsafe` pointer/slice reconstruction is isolated solely in [`ffi`],
//! backed by fail-closed pure-safe validation and a lock-free call ledger in
//! [`boundary`]. Zero C/C++ sources exist anywhere in this crate.

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

pub mod boundary;
pub mod ffi;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;

pub use boundary::{
    ABI_LEDGER_BITS, ABI_LEDGER_MAX, ABI_LIBRARY_COUNT, AbiCallLedger, AbiLedgerSnapshot,
    ElysianAbiStatus, MAX_ABI_ELEMENTS, MAX_ABI_PTR_BYTES, abi_ledger_step, library_kind_from_id,
    library_soname_cstr, map_ml_error, pack_abi_ledger, unpack_abi_ledger, validate_ptr_range,
};
