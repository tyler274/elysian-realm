//! Pure-safe (`#![forbid(unsafe_code)]`) read-only forensic disaster-recovery
//! policy engine and guided repair planner for Elysian Realm (`DAB-738`).
//!
//! Guarantees:
//! - Read-only forensic mode can NEVER authorize mutating or destructive ops.
//! - Protected ZFS pools (`agents`, `rpool`) cannot be destroyed under any mode.
//! - Mutating repairs on protected pools require explicit double-confirmation
//!   plus matching typed pool name confirmation.
//! - Command arguments are strictly allowlisted and sanitized against NUL,
//!   control bytes, and path traversal.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod planner;
pub mod policy;

#[cfg(kani)]
mod kani_proofs;

pub use planner::{DisasterScenario, RecoveryPlan, RecoveryStep, build_recovery_plan};
pub use policy::{
    AuthorizedCommand, Binary, OperationMode, PROTECTED_POOLS, PolicyError, RepairAction,
    authorize_action, is_destructive, is_mutating, is_protected_pool, validate_identifier,
    validate_mount_path,
};
