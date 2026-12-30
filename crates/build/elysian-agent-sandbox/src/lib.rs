//! Pure-safe lifecycle CLI, strict input validation, atomic lease
//! coordination, shared cache layout, drop-only spool verification, Zed
//! Remote-SSH/`AF_VSOCK` config generation, and ACP swarm lifecycle hooks for
//! `agents/elysian/*` sandboxes (`DAB-1192`, `DAB-1185`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod acp;
pub mod cli;
pub mod config;
pub mod lease;
pub mod validate;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

use core::fmt;

/// Unified fail-closed error type for `elysian-agent-sandbox`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SandboxError {
    /// Worker identifier failed allowlist validation.
    InvalidWorkerId,
    /// Snapshot label failed allowlist validation.
    InvalidSnapshotLabel,
    /// Sandbox profile name failed allowlist validation.
    InvalidProfileName,
    /// ZFS dataset name is outside `agents/elysian/` or contains forbidden segments.
    InvalidDatasetName,
    /// Relative subpath attempted traversal, `.zfs` escape, or forbidden characters.
    InvalidSubpath,
    /// Containment tier string was unrecognized.
    InvalidTier,
    /// Requested containment tier would downgrade an existing worker.
    TierDowngradeForbidden,
    /// `AF_VSOCK` CID was reserved (`< 100`) or invalid (`u32::MAX`).
    InvalidVsockCid,
    /// Drop-only spool mode did not enforce sticky + write-only (`0o1733`).
    InvalidSpoolMode,
    /// Pool quota parameter exceeded bounds or overflowed.
    InvalidPoolQuota,
    /// Worker lease transition violated state-machine invariants.
    InvalidLeaseTransition {
        /// Current lease phase tag.
        from: u8,
        /// Requested target lease phase tag.
        to: u8,
    },
    /// Checkpoint generation counter would overflow 24 bits.
    CheckpointGenOverflow,
    /// Rollback targeted a future or missing checkpoint generation.
    InvalidRollbackGeneration,
    /// ACP lifecycle hook sequence number was not strictly monotonic.
    NonMonotonicHookSeq,
    /// CLI arguments were missing, duplicated, or malformed.
    InvalidCliArgs(&'static str),
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWorkerId => f.write_str("invalid worker-id"),
            Self::InvalidSnapshotLabel => f.write_str("invalid snapshot label"),
            Self::InvalidProfileName => f.write_str("invalid profile name"),
            Self::InvalidDatasetName => {
                f.write_str("invalid dataset name (must be under agents/elysian/)")
            }
            Self::InvalidSubpath => f.write_str("invalid relative subpath"),
            Self::InvalidTier => {
                f.write_str("invalid containment tier (expected ns, microvm, or vtl1)")
            }
            Self::TierDowngradeForbidden => f.write_str("containment tier downgrade forbidden"),
            Self::InvalidVsockCid => f.write_str("invalid AF_VSOCK CID (expected 100..u32::MAX)"),
            Self::InvalidSpoolMode => f.write_str("drop-only spool mode must be 0o1733"),
            Self::InvalidPoolQuota => f.write_str("invalid pool quota parameters"),
            Self::InvalidLeaseTransition { from, to } => {
                write!(f, "invalid lease transition {from} -> {to}")
            }
            Self::CheckpointGenOverflow => f.write_str("checkpoint generation overflow"),
            Self::InvalidRollbackGeneration => {
                f.write_str("invalid rollback checkpoint generation")
            }
            Self::NonMonotonicHookSeq => {
                f.write_str("ACP hook sequence number must strictly increase")
            }
            Self::InvalidCliArgs(msg) => write!(f, "invalid CLI arguments: {msg}"),
        }
    }
}

impl std::error::Error for SandboxError {}
