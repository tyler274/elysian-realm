//! Pure-safe multi-libc conformance oracle covering `glibc`,
//! `elysian-relibc`, `eyra`/`c-ward` static zero-C, and `musl` (`DAB-609`,
//! `DAB-615`, `DAB-616`).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod bench_schema;
pub mod elf_purity;
pub mod matrix;
pub mod syscall_parity;

#[cfg(kani)]
mod kani_proofs;

/// Unified fail-closed error returned by `elysian-libc-oracle`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LibcOracleError {
    /// A static zero-C profile violated pure-Rust, `PT_INTERP`, or C-object invariants.
    InvalidZeroCProfile,
    /// Syscall table contained duplicate entries or unsupported required syscalls.
    SyscallParityMismatch,
    /// ABI struct size or alignment did not match the Linux v7.4 baseline.
    StructLayoutMismatch,
    /// Observed errno value fell outside the canonical Linux range.
    InvalidErrno,
    /// Binary metadata contained `PT_INTERP`, forbidden `DT_NEEDED`, or C symbols.
    ZeroCPurityViolation,
    /// Binary or workload identifier contained unsafe characters.
    InvalidIdentifier,
    /// Benchmark sample had inverted quantiles (`p99 < p50`) or zeroed metrics.
    InvalidBenchSample,
    /// Checked arithmetic overflowed during ratio or parity calculation.
    ArithmeticOverflow,
}
