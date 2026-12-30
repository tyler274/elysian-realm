//! Clean-room Windows/GDK synthetic Mode-1 oracle and confined Mode-2
//! external black-box policy contracts (`DAB-1720`, Milestone M39.5).
//!
//! Zero GPL-3.0 source, zero binaries, and zero vendor blobs are included.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod latch;
pub mod mode1;
pub mod mode2;
pub mod pe64;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use latch::{
    AtomicOracleLatch, ORACLE_FAULT_BIT, ORACLE_RUN_MASK, pack_oracle_latch, unpack_oracle_latch,
};
pub use mode1::{MODE1_CHECK_COUNT, Mode1Summary, run_mode1_synthetic_oracle};
pub use mode2::{
    ALLOWED_PREFIX_ROOT, ExternalOraclePolicy, ExternalOracleStatus, SHA256_HEX_LEN,
    is_confined_prefix, is_valid_sha256_hex, validate_external_policy,
};
pub use pe64::{
    MAX_PE64_BYTES, PE_DOS_MAGIC, PE_MACHINE_AMD64, PE_NT_SIGNATURE, PE64_OPT_MAGIC,
    Pe64HeaderSummary, build_synthetic_pe64, parse_pe64_header,
};

/// Errors produced by oracle parsing, confinement checks, or Mode-1 checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OracleError {
    /// Synthetic PE64 header failed magic, machine, size, or bounds checks.
    InvalidPe64,
    /// External prefix path escaped `/agents/elysian/host/tmp` or was invalid.
    PrefixDenied,
    /// Required SHA-256 hex digest was malformed or missing.
    InvalidSha256,
    /// External runner violated network-isolation or read-only-bind invariants.
    IsolationViolated,
    /// One or more Mode-1 synthetic oracle checks failed.
    Mode1Failure,
}
