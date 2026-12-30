//! Deterministic 4-way advisory classifier and subsystem ownership lookup.

use crate::model::{AdvisoryKind, AdvisoryMetadata, UpstreamFamily};

/// Scalar classification code: prevented by Rust memory safety (`#![forbid(unsafe_code)]`).
pub const CLASS_MEMORY_SAFETY_PREVENTED: u8 = 0;
/// Scalar classification code: logic or concurrency bug relevant to Elysian Realm.
pub const CLASS_LOGIC_OR_CONCURRENCY: u8 = 1;
/// Scalar classification code: performance optimization candidate.
pub const CLASS_PERF_CANDIDATE: u8 = 2;
/// Scalar classification code: not applicable to Elysian Realm.
pub const CLASS_NOT_APPLICABLE: u8 = 3;

/// Deterministic 4-way classification of an upstream advisory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Classification {
    /// Bug class structurally prevented by `#![forbid(unsafe_code)]` Rust.
    MemorySafetyPrevented = CLASS_MEMORY_SAFETY_PREVENTED,
    /// Logic, authorization, or concurrency issue relevant to Elysian Realm.
    LogicOrConcurrencyRelevant = CLASS_LOGIC_OR_CONCURRENCY,
    /// Algorithmic or hot-path performance candidate.
    PerfOptimizationCandidate = CLASS_PERF_CANDIDATE,
    /// Subsystem absent or out of scope for Elysian Realm.
    NotApplicable = CLASS_NOT_APPLICABLE,
}

impl Classification {
    /// Canonical uppercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MemorySafetyPrevented => "MEMORY_SAFETY_PREVENTED",
            Self::LogicOrConcurrencyRelevant => "LOGIC_OR_CONCURRENCY_RELEVANT",
            Self::PerfOptimizationCandidate => "PERF_OPTIMIZATION_CANDIDATE",
            Self::NotApplicable => "NOT_APPLICABLE",
        }
    }

    /// Numeric scalar code mirrored in Verus and Kani proofs.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Pure scalar deterministic 4-way classification function.
#[must_use]
pub const fn classify_code(kind_code: u8, subsystem_present: bool, rust_forbid_unsafe: bool) -> u8 {
    if !subsystem_present || kind_code == (AdvisoryKind::OutOfScope as u8) {
        return CLASS_NOT_APPLICABLE;
    }
    if kind_code == (AdvisoryKind::MemorySafety as u8) && rust_forbid_unsafe {
        return CLASS_MEMORY_SAFETY_PREVENTED;
    }
    if kind_code == (AdvisoryKind::PerfImprovement as u8) {
        return CLASS_PERF_CANDIDATE;
    }
    CLASS_LOGIC_OR_CONCURRENCY
}

/// Classifies a validated [`AdvisoryMetadata`] record into one of 4 buckets.
#[must_use]
pub const fn classify_advisory(advisory: &AdvisoryMetadata) -> Classification {
    match classify_code(
        advisory.kind as u8,
        advisory.subsystem_present,
        advisory.rust_forbid_unsafe,
    ) {
        CLASS_MEMORY_SAFETY_PREVENTED => Classification::MemorySafetyPrevented,
        CLASS_LOGIC_OR_CONCURRENCY => Classification::LogicOrConcurrencyRelevant,
        CLASS_PERF_CANDIDATE => Classification::PerfOptimizationCandidate,
        _ => Classification::NotApplicable,
    }
}

/// Ownership mapping entry linking an upstream `(family, subsystem)` to an
/// Elysian Realm repository and crate path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubsystemMapping {
    /// Upstream family.
    pub family: UpstreamFamily,
    /// Upstream subsystem slug.
    pub subsystem: &'static str,
    /// Owning GitHub repository.
    pub owner_repo: &'static str,
    /// Owning crate path inside `owner_repo`.
    pub owner_crate: &'static str,
}

/// Default declarative ownership table covering all 6 upstream families.
pub const DEFAULT_SUBSYSTEM_MAP: &[SubsystemMapping] = &[
    SubsystemMapping {
        family: UpstreamFamily::Linux,
        subsystem: "mm",
        owner_repo: "tyler274/Elysia",
        owner_crate: "crates/core/memory",
    },
    SubsystemMapping {
        family: UpstreamFamily::Linux,
        subsystem: "xfs",
        owner_repo: "tyler274/Elysia",
        owner_crate: "crates/fs/fs-xfs",
    },
    SubsystemMapping {
        family: UpstreamFamily::Linux,
        subsystem: "io_uring",
        owner_repo: "tyler274/Elysia",
        owner_crate: "crates/security/security",
    },
    SubsystemMapping {
        family: UpstreamFamily::Linux,
        subsystem: "net",
        owner_repo: "tyler274/Elysia",
        owner_crate: "crates/net/net-fw",
    },
    SubsystemMapping {
        family: UpstreamFamily::Bcachefs,
        subsystem: "btree",
        owner_repo: "tyler274/Elysia",
        owner_crate: "crates/zfs/elysia-zfs",
    },
    SubsystemMapping {
        family: UpstreamFamily::OpenZfs,
        subsystem: "dmu",
        owner_repo: "tyler274/Elysia",
        owner_crate: "crates/zfs/elysia-zfs",
    },
    SubsystemMapping {
        family: UpstreamFamily::FreeBsd,
        subsystem: "capsicum",
        owner_repo: "tyler274/Elysia",
        owner_crate: "crates/security/caps",
    },
    SubsystemMapping {
        family: UpstreamFamily::OpenBsd,
        subsystem: "pinsyscalls",
        owner_repo: "tyler274/Elysia",
        owner_crate: "crates/security/security",
    },
    SubsystemMapping {
        family: UpstreamFamily::Ecosystem,
        subsystem: "linker",
        owner_repo: "tyler274/ElyLD",
        owner_crate: "crates/elyld-elf",
    },
    SubsystemMapping {
        family: UpstreamFamily::Ecosystem,
        subsystem: "allocator",
        owner_repo: "tyler274/ElyMalloc",
        owner_crate: "rust/crates/elymalloc-core",
    },
    SubsystemMapping {
        family: UpstreamFamily::Ecosystem,
        subsystem: "bootloader",
        owner_repo: "tyler274/PhiLia093",
        owner_crate: "crates/bls",
    },
];

/// Resolves the owning `(repo, crate)` for an upstream `(family, subsystem)`.
#[must_use]
pub fn resolve_owner(family: UpstreamFamily, subsystem: &str) -> (&'static str, &'static str) {
    for entry in DEFAULT_SUBSYSTEM_MAP {
        if entry.family == family && entry.subsystem == subsystem {
            return (entry.owner_repo, entry.owner_crate);
        }
    }
    ("tyler274/elysian-realm", "crates/os/elysian-upstream-watch")
}
