//! Pure-safe agent guardrails for Elysian Realm (`DAB-1056`, `DAB-1055`).
//!
//! Provides a zero-dependency, `#![forbid(unsafe_code)]` safety layer combining:
//! - A 7-bit capability lattice and high-stakes action gate ([`capability`]).
//! - Single-use, expiring, digest-bound HITL approval tokens ([`hitl`]).
//! - An atomic kill-switch and voice-interrupt preemption fence ([`kill_switch`]).
//! - Prompt-injection/OCR/transcript taint isolation ([`untrusted`]).
//! - A transactional ZFS `(re)deploy` snapshot/health-check/rollback FSM ([`zfs_tx`]).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod capability;
pub mod hitl;
pub mod kill_switch;
pub mod untrusted;
pub mod zfs_tx;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;

pub use capability::{CapSet, Capability, HighStakesAction, check_action_permitted};
pub use hitl::{ApprovalToken, MAX_CONSUMED_TOKENS, TokenLedger};
pub use kill_switch::{KillSwitch, KillSwitchState};
pub use untrusted::{MAX_UNTRUSTED_BYTES, UntrustedSource, UntrustedText};
pub use zfs_tx::{DeployPhase, ZfsTxError, ZfsTxMachine};

/// Shared fail-closed error type returned by guardrail checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardrailError {
    /// Granted capability set does not cover all required capabilities.
    MissingCapability {
        /// Capability bits missing from the grant.
        missing_bits: u8,
    },
    /// Action requires explicit HITL approval token verification.
    HitlApprovalRequired,
    /// Approval token ID is zero or already consumed (replay attempt).
    TokenReplayed,
    /// Approval token has passed its expiration tick.
    TokenExpired,
    /// Approval token digest or capability scope does not match the action.
    TokenMismatch,
    /// Approval token ledger reached bounded capacity.
    TokenLedgerFull,
    /// Permanent kill switch has been tripped.
    KillSwitchEngaged,
    /// Scoped voice-interrupt epoch advanced since work began.
    VoiceInterrupted {
        /// Epoch expected by the caller.
        expected: u64,
        /// Current observed epoch.
        observed: u64,
    },
    /// Untrusted text exceeded [`MAX_UNTRUSTED_BYTES`].
    UntrustedTooLarge,
    /// Untrusted text contained disallowed delimiter/control spoofing.
    UntrustedDelimiterSpoof,
    /// Requested ZFS transactional state transition is invalid.
    InvalidTxTransition(ZfsTxError),
}
