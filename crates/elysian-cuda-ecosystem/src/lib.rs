//! Pure-safe CUDA ecosystem conformance registry, backend capability matrix,
//! suite and workload manifests, numerical tolerance verifier, and lock-free
//! run ledger for Elysian Realm (`DAB-1082`, `DAB-1081`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod abi_dispatch;
pub mod backends;
pub mod cuda13_coopmat;
pub mod ledger;
pub mod registry;
pub mod selfhost_fixpoint;
pub mod suites;
pub mod tolerance;

#[cfg(kani)]
mod kani_abi_dispatch;
#[cfg(kani)]
mod kani_cuda13_coopmat;
#[cfg(kani)]
mod kani_proofs;
#[cfg(kani)]
mod kani_selfhost_fixpoint;
#[cfg(all(test, loom))]
mod loom_tests;

use core::fmt;

pub use backends::{
    ALL_KNOWN_FEATURE_BITS, BACKEND_COUNT, BackendCaps, BackendFeature, BackendKind, BackendTier,
    backend_caps, default_backend_matrix, eligible_backends,
};
pub use ledger::{
    LEDGER_COUNTER_BITS, LEDGER_COUNTER_MAX, LEDGER_FINALIZED_SHIFT, LedgerSnapshot, SuiteRunLedger,
};
pub use registry::{
    ConformanceRegistry, MAX_REGISTRY_ENTRIES, RatchetCounts, RatchetVerdict, Regression,
    SuiteDomain, SuiteEntry, SuiteKey, SuiteStatus, is_transition_monotonic, status_rank,
};
pub use suites::{
    CUDA_SAMPLE_CATEGORY_COUNT, CtestSpec, CudaSampleCategory, EXTERNAL_FRAMEWORK_COUNT,
    FIRST_PARTY_WORKLOAD_COUNT, FirstPartyWorkload, FrameworkKind, FrameworkSuiteManifest,
    WorkloadManifest, default_cuda_samples_matrix, default_framework_manifests,
    default_workload_manifests,
};
pub use tolerance::{
    ComparisonReport, ToleranceSpec, assert_within_tolerance_f32, compare_f32_slice,
    compare_f64_slice, is_within_scaled_tolerance, is_within_tolerance,
};

/// Errors returned by ecosystem contract validation and comparison helpers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EcosystemError {
    /// A registry capacity limit would be exceeded.
    RegistryFull {
        /// Configured maximum number of entries.
        max_entries: usize,
    },
    /// A required backend feature bit is unsupported on the selected backend.
    UnsupportedFeatures {
        /// Backend that rejected the requirement.
        backend: BackendKind,
        /// Missing feature bitmask.
        missing_bits: u32,
    },
    /// A backend name could not be parsed.
    UnknownBackend {
        /// Unrecognized backend identifier.
        name: String,
    },
    /// A suite status string could not be parsed.
    UnknownStatus {
        /// Unrecognized status identifier.
        name: String,
    },
    /// A tolerance specification contained a negative or non-finite value.
    InvalidTolerance {
        /// Human-readable reason for rejection.
        reason: &'static str,
    },
    /// Two compared slices had different lengths.
    LengthMismatch {
        /// Length of the actual output slice.
        actual: usize,
        /// Length of the expected reference slice.
        expected: usize,
    },
    /// Numerical comparison failed tolerance or encountered NaN/Inf.
    ToleranceExceeded {
        /// First failing element index.
        index: usize,
        /// Total number of mismatching elements.
        mismatches: usize,
        /// True when any NaN or Inf value was observed.
        non_finite: bool,
    },
    /// A suite or workload manifest failed contract validation.
    InvalidManifest {
        /// Human-readable reason for rejection.
        reason: &'static str,
    },
}

impl fmt::Display for EcosystemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RegistryFull { max_entries } => {
                write!(f, "conformance registry full (max={max_entries})")
            }
            Self::UnsupportedFeatures {
                backend,
                missing_bits,
            } => write!(
                f,
                "backend {} missing required feature bits 0x{missing_bits:x}",
                backend.as_str()
            ),
            Self::UnknownBackend { name } => write!(f, "unknown backend: {name}"),
            Self::UnknownStatus { name } => write!(f, "unknown suite status: {name}"),
            Self::InvalidTolerance { reason } => write!(f, "invalid tolerance: {reason}"),
            Self::LengthMismatch { actual, expected } => {
                write!(
                    f,
                    "slice length mismatch: actual={actual}, expected={expected}"
                )
            }
            Self::ToleranceExceeded {
                index,
                mismatches,
                non_finite,
            } => write!(
                f,
                "tolerance exceeded at index {index} ({mismatches} mismatches, non_finite={non_finite})"
            ),
            Self::InvalidManifest { reason } => write!(f, "invalid manifest: {reason}"),
        }
    }
}

impl std::error::Error for EcosystemError {}
