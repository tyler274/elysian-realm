//! Dependently-typed Rust and AnTT refinement frontend for ElyNix (`DAB-3418`, M50.2).
//!
//! Parses `.rt` refinement config syntax, checks linear capability/secret token
//! consumption, `#[total]`/`#[never_panics]` obligations, ghost-field erasure,
//! HIT-normalized order-independent derivation input sets, and disjoint
//! port/mount/ZFS ownership, then lowers cleanly into [`elynix_typed_ir::TypedModule`]
//! and integrates with [`elysian_antt_bridge`] for clean-cache `antt-core` rechecks
//! and bounded `antt-lsp` diagnostic framing.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod ast;
pub mod bridge;
pub mod checker;
pub mod latch;
pub mod lowering;
pub mod parser;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;

pub use ast::{
    LinearKind, LinearToken, MAX_CLAUSES, MAX_CONFIGS, MAX_FIELDS, MAX_INPUT_SET, MAX_MOUNTS,
    MAX_PORTS, MAX_SOURCE_BYTES, MAX_SOURCE_LINES, MAX_ZFS_DATASETS, MountClaim, PortClaim,
    PortProto, RtClause, RtConfig, RtField, RtModule, RtType, ZfsClaim,
};
pub use bridge::{build_antt_lsp_diagnostics, parse_antt_lsp_frame, verify_rattle_with_antt};
pub use checker::{
    check_module, hit_normalize_inputs, is_clause_total_safe, mounts_overlap,
    validate_linear_tokens, validate_zfs_dataset, zfs_datasets_overlap,
};
pub use latch::{
    AtomicRattleLatch, RATTLE_ACTIVE_MASK, RATTLE_EPOCH_MASK, RATTLE_EPOCH_SHIFT, RATTLE_FAULT_BIT,
    pack_rattle_latch, unpack_rattle_latch,
};
pub use lowering::{lower_rt_to_typed_module, lower_rt_verified};
pub use parser::parse_rt_module;

/// Errors emitted by `.rt` parsing, refinement checking, lowering, and AnTT bridging.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RattleError {
    /// Input exceeded a hard byte, line, or entry bound.
    LimitExceeded(&'static str),
    /// Malformed `.rt` source syntax at a 1-based line number.
    ParseError {
        /// 1-based line number where parsing failed.
        line: usize,
        /// Short diagnostic message.
        message: &'static str,
    },
    /// Linear capability or secret token was leaked, duplicated, or double-consumed.
    LinearTokenViolation {
        /// Token name.
        token: String,
        /// Reason for the violation.
        reason: &'static str,
    },
    /// `#[total]` or `#[never_panics]` contract violated by a clause or attribute.
    TotalityViolation(&'static str),
    /// Ghost field leaked into runtime environment or outputs.
    GhostLeak(String),
    /// Disjoint port claim conflicted or was invalid (`port == 0`).
    PortConflict(PortProto, u16),
    /// Disjoint mount path conflicted, overlapped, or hit a denied prefix.
    MountConflict(String),
    /// Disjoint ZFS dataset conflicted, overlapped, or was malformed.
    ZfsConflict(String),
    /// Underlying `elynix-typed-ir` lowering failure.
    Lowering(String),
    /// Underlying `elysian-antt-bridge` verification or framing failure.
    Antt(String),
    /// Latch is permanently faulted or saturated.
    Faulted,
}

impl core::fmt::Display for RattleError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::LimitExceeded(what) => write!(f, "limit exceeded: {what}"),
            Self::ParseError { line, message } => {
                write!(f, "parse error at line {line}: {message}")
            }
            Self::LinearTokenViolation { token, reason } => {
                write!(f, "linear token violation for `{token}`: {reason}")
            }
            Self::TotalityViolation(what) => write!(f, "totality violation: {what}"),
            Self::GhostLeak(name) => write!(f, "ghost field leaked to runtime: {name}"),
            Self::PortConflict(proto, port) => write!(f, "port conflict: {proto:?} {port}"),
            Self::MountConflict(path) => write!(f, "mount conflict or invalid path: {path}"),
            Self::ZfsConflict(ds) => write!(f, "zfs dataset conflict or invalid name: {ds}"),
            Self::Lowering(msg) => write!(f, "typed IR lowering error: {msg}"),
            Self::Antt(msg) => write!(f, "AnTT bridge error: {msg}"),
            Self::Faulted => write!(f, "rattle latch is faulted"),
        }
    }
}

impl std::error::Error for RattleError {}

impl From<elynix_typed_ir::LoweringError> for RattleError {
    fn from(err: elynix_typed_ir::LoweringError) -> Self {
        Self::Lowering(err.to_string())
    }
}

impl From<elysian_antt_bridge::AnttError> for RattleError {
    fn from(err: elysian_antt_bridge::AnttError) -> Self {
        Self::Antt(err.to_string())
    }
}
