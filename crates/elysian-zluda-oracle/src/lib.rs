//! Pure-safe `#![no_std]` (`+ alloc`) differential CUDA/ZLUDA trace
//! comparator, conformance baseline ratchet validator, and lock-free oracle
//! latch (`DAB-1560`, Milestone M31.4).
//!
//! Zero C++, ROCm, or LLVM dependencies are linked into this crate or any core
//! Elysia runtime crate; `vosen/ZLUDA` runs strictly as an opt-in userspace
//! differential oracle.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod baseline;
pub mod latch;
pub mod trace;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use baseline::{
    IcdKind, MAX_ICD_NAME_LEN, RatchetError, SuiteSnapshot, SuiteStatus, is_safe_icd_name,
    ratchet_suite_counts,
};
pub use latch::{
    AtomicOracleLatch, MAX_ORACLE_EPOCH, ORACLE_EPOCH_SHIFT, ORACLE_STATE_MASK, OracleLatchError,
    OracleLatchState, pack_oracle_word, unpack_oracle_word,
};
pub use trace::{
    CUDA_POISON_HANDLE, DifferentialVerdict, MAX_SYMBOL_LEN, MAX_TRACE_EVENTS, TraceCallRecord,
    compare_trace_sequences, is_safe_api_symbol,
};
