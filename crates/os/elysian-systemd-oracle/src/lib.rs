//! Clean-room differential systemd/udev C-ABI oracle (`DAB-2006`, Milestone M47.6).
//!
//! Compares Elysia's `libsystemd.so.0`, `libudev.so.1`, and CLI replacements
//! against read-only stock C `systemd` ELF symbol tables, version tags, struct
//! layouts, errno contracts, and CLI outputs without copying LGPL-2.1 code.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod cli_oracle;
pub mod elf_oracle;
pub mod latch;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use cli_oracle::{CliOracleCase, CliOracleResult, compare_cli_outputs};
pub use elf_oracle::{
    ErrnoExpectation, MAX_CLI_CASES, MAX_ORACLE_SYMBOLS, StructAbiExpectation, SymbolDiffReport,
    VersionMismatch, compare_errno, compare_struct_layout, diff_symbols, parse_readelf_dynsyms,
    parse_version_script,
};
pub use latch::{
    AtomicOracleLatch, ORACLE_COUNT_MASK, ORACLE_EPOCH_MASK, ORACLE_EPOCH_SHIFT, ORACLE_FAULT_BIT,
    pack_oracle_latch, unpack_oracle_latch,
};

/// Errors produced by `elysian-systemd-oracle` parsing and parity comparisons.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OracleError {
    /// Input exceeded [`MAX_ORACLE_SYMBOLS`] or [`MAX_CLI_CASES`] safety cap.
    LimitExceeded(&'static str),
    /// Version-script block was malformed or empty.
    InvalidVersionScript,
    /// Struct ABI size or alignment disagreed with expected C layout.
    StructAbiMismatch {
        /// Type name under verification.
        name: &'static str,
        /// Expected byte size.
        expected_size: usize,
        /// Observed byte size.
        actual_size: usize,
        /// Expected alignment.
        expected_align: usize,
        /// Observed alignment.
        actual_align: usize,
    },
    /// C-caller return value or errno disagreed with expected contract.
    ErrnoMismatch {
        /// Function name under verification.
        symbol: &'static str,
        /// Expected return/errno value.
        expected: i32,
        /// Observed return/errno value.
        actual: i32,
    },
}
