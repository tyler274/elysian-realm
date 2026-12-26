//! Pure-safe clean-room multi-upstream advisory metadata watcher, 4-way
//! classifier, ticket/Verus skeleton generator, and fail-closed CVE ratchet
//! (`DAB-1402`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod classify;
pub mod model;
pub mod ratchet;
pub mod scaffold;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;

pub use classify::{
    CLASS_LOGIC_OR_CONCURRENCY, CLASS_MEMORY_SAFETY_PREVENTED, CLASS_NOT_APPLICABLE,
    CLASS_PERF_CANDIDATE, Classification, SubsystemMapping, classify_advisory, classify_code,
    resolve_owner,
};
pub use model::{
    AdvisoryKind, AdvisoryMetadata, MAX_ADVISORY_ID_BYTES, MAX_ADVISORY_SUMMARY_BYTES,
    MAX_COPIED_SOURCE_LINES, UpstreamFamily, sanitize_untrusted_summary,
    validate_advisory_metadata,
};
pub use ratchet::{AtomicWatchState, CveRatchet, evaluate_ratchet_step, is_ratchet_step_valid};
pub use scaffold::{TicketAndProofSkeleton, compute_advisory_fingerprint, generate_skeleton};

/// Unified fail-closed error returned by `elysian-upstream-watch`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpstreamWatchError {
    /// Advisory identifier is empty, too long, or contains disallowed bytes.
    InvalidAdvisoryId,
    /// Subsystem name is empty, too long, or contains disallowed bytes.
    InvalidSubsystem,
    /// Summary is empty or exceeds [`MAX_ADVISORY_SUMMARY_BYTES`].
    InvalidSummary,
    /// Summary attempted closing-delimiter spoofing (`</UNTRUSTED_`).
    DelimiterSpoof,
    /// License boundary violated: copied upstream source lines must be `0`.
    SourceCodeCopyForbidden,
    /// Unknown upstream family name.
    UnknownFamily,
    /// Unknown advisory kind name.
    UnknownKind,
    /// Fail-closed CVE ratchet regression detected.
    RatchetRegression,
}
