//! Clean-room Nix store database, ZFS CoW backend trait, daemon wire codec,
//! and formally verified mark-and-sweep garbage collector.
//!
//! All modules use safe Rust (`#![forbid(unsafe_code)]`) with zero external
//! dependencies outside sibling crate `elynix-compat`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod daemon;
pub mod db;
pub mod gc;
pub mod zfs;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use daemon::{
    DaemonError, DaemonRequest, DaemonResponse, MAX_FRAME_LEN, PROTOCOL_VERSION_1_35,
    PROTOCOL_VERSION_1_37, STDERR_ERROR, STDERR_LAST, STDERR_NEXT, StoreDaemon,
    WOP_ADD_TO_STORE_NAR, WOP_BUILD_DERIVATION, WOP_COLLECT_GARBAGE, WOP_IS_VALID_PATH,
    WOP_QUERY_PATH_INFO, WORKER_MAGIC_1, WORKER_MAGIC_2, WireReader, WireWriter,
    negotiate_protocol_version,
};
pub use db::{
    CaRealization, CaRealizationKey, StoreDb, StoreTx, ValidPathInfo, decode_snapshot,
    encode_snapshot,
};
pub use gc::{GcAction, GcGraphModel, GcReport, collect_garbage};
pub use zfs::{MemoryZfsBackend, ZfsBackendStats, ZfsStoreBackend};

use std::fmt;

use elynix_compat::StorePathError;

/// Unified error type returned by `elynix-store` operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// Invalid Nix store path syntax or store directory mismatch.
    InvalidStorePath(StorePathError),
    /// Referenced path was not found in the valid-path database.
    PathNotFound(String),
    /// Attempted to register a duplicate path or conflicting CA realization.
    AlreadyExists(String),
    /// Snapshot corruption, bad magic, or SHA-256 digest mismatch.
    CorruptSnapshot(String),
    /// Transaction conflict or operation attempted without an active transaction.
    TransactionError(String),
    /// Wire-protocol framing, magic, or opcode error.
    Protocol(String),
    /// Storage backend error (e.g. missing dataset, refcount violation, busy clone).
    Backend(String),
    /// Garbage-collection invariant violation or capacity exceeded.
    GcError(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidStorePath(e) => write!(f, "invalid store path: {e}"),
            Self::PathNotFound(p) => write!(f, "store path not found: {p}"),
            Self::AlreadyExists(p) => write!(f, "store path already exists: {p}"),
            Self::CorruptSnapshot(m) => write!(f, "corrupt store snapshot: {m}"),
            Self::TransactionError(m) => write!(f, "transaction error: {m}"),
            Self::Protocol(m) => write!(f, "daemon protocol error: {m}"),
            Self::Backend(m) => write!(f, "store backend error: {m}"),
            Self::GcError(m) => write!(f, "gc error: {m}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<StorePathError> for StoreError {
    fn from(err: StorePathError) -> Self {
        Self::InvalidStorePath(err)
    }
}

/// Convenience result alias for `elynix-store`.
pub type StoreResult<T> = Result<T, StoreError>;
