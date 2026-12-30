//! Clean-room advisory metadata types and strict license-boundary validators.

use crate::UpstreamWatchError;

/// Maximum byte length allowed for an advisory identifier (e.g. `CVE-2026-12345`).
pub const MAX_ADVISORY_ID_BYTES: usize = 64;
/// Maximum byte length allowed for a subsystem slug.
pub const MAX_SUBSYSTEM_BYTES: usize = 64;
/// Maximum byte length allowed for an advisory summary.
pub const MAX_ADVISORY_SUMMARY_BYTES: usize = 4096;
/// Strict license-boundary ceiling: zero upstream GPL/CDDL source lines allowed.
pub const MAX_COPIED_SOURCE_LINES: u32 = 0;

/// Supported upstream advisory families (6 total).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum UpstreamFamily {
    /// Upstream Linux kernel (`linux`).
    Linux = 0,
    /// Upstream `bcachefs` / `bcachefs-tools` (`bcachefs`).
    Bcachefs = 1,
    /// Upstream OpenZFS (`openzfs`).
    OpenZfs = 2,
    /// Upstream FreeBSD (`freebsd`).
    FreeBsd = 3,
    /// Upstream OpenBSD (`openbsd`).
    OpenBsd = 4,
    /// Rust/C/firmware ecosystem advisories (`ecosystem`).
    Ecosystem = 5,
}

impl UpstreamFamily {
    /// All six supported upstream families in canonical order.
    pub const ALL: [Self; 6] = [
        Self::Linux,
        Self::Bcachefs,
        Self::OpenZfs,
        Self::FreeBsd,
        Self::OpenBsd,
        Self::Ecosystem,
    ];

    /// Canonical lowercase family slug.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Bcachefs => "bcachefs",
            Self::OpenZfs => "openzfs",
            Self::FreeBsd => "freebsd",
            Self::OpenBsd => "openbsd",
            Self::Ecosystem => "ecosystem",
        }
    }

    /// Parses a canonical family slug.
    pub fn parse(raw: &str) -> Result<Self, UpstreamWatchError> {
        match raw.trim() {
            "linux" => Ok(Self::Linux),
            "bcachefs" => Ok(Self::Bcachefs),
            "openzfs" => Ok(Self::OpenZfs),
            "freebsd" => Ok(Self::FreeBsd),
            "openbsd" => Ok(Self::OpenBsd),
            "ecosystem" => Ok(Self::Ecosystem),
            _ => Err(UpstreamWatchError::UnknownFamily),
        }
    }
}

/// High-level root-cause category extracted from advisory metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AdvisoryKind {
    /// Memory-safety bug class (UAF, buffer overflow, double-free, OOB read/write).
    MemorySafety = 0,
    /// Logic, authorization, parsing, or validation bug.
    LogicDefect = 1,
    /// Concurrency race, deadlock, lock-ordering, or TOCTOU bug.
    ConcurrencyRace = 2,
    /// Performance improvement or algorithmic complexity fix.
    PerfImprovement = 3,
    /// Feature/driver/subsystem absent from Elysian Realm.
    OutOfScope = 4,
}

impl AdvisoryKind {
    /// Parses a canonical kind slug.
    pub fn parse(raw: &str) -> Result<Self, UpstreamWatchError> {
        match raw.trim() {
            "memory_safety" => Ok(Self::MemorySafety),
            "logic_defect" => Ok(Self::LogicDefect),
            "concurrency_race" => Ok(Self::ConcurrencyRace),
            "perf_improvement" => Ok(Self::PerfImprovement),
            "out_of_scope" => Ok(Self::OutOfScope),
            _ => Err(UpstreamWatchError::UnknownKind),
        }
    }

    /// Canonical lowercase kind slug.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MemorySafety => "memory_safety",
            Self::LogicDefect => "logic_defect",
            Self::ConcurrencyRace => "concurrency_race",
            Self::PerfImprovement => "perf_improvement",
            Self::OutOfScope => "out_of_scope",
        }
    }
}

/// Metadata-only advisory record (zero upstream GPL/CDDL source code permitted).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdvisoryMetadata {
    /// Upstream family.
    pub family: UpstreamFamily,
    /// Stable advisory identifier (e.g. `CVE-2026-12345`, `RUSTSEC-2026-0001`).
    pub advisory_id: String,
    /// Upstream subsystem slug (e.g. `mm`, `xfs`, `dmu`, `capsicum`).
    pub subsystem: String,
    /// Metadata-derived root-cause kind.
    pub kind: AdvisoryKind,
    /// Short human-readable summary (untrusted external input).
    pub summary: String,
    /// Number of upstream source lines copied (must strictly be `0`).
    pub copied_source_lines: u32,
    /// Whether the affected subsystem is implemented in Elysian Realm.
    pub subsystem_present: bool,
    /// Whether the affected code path runs inside a `#![forbid(unsafe_code)]` Rust crate.
    pub rust_forbid_unsafe: bool,
}

/// Pure ASCII-safe identifier validator for advisory IDs and subsystem slugs.
#[must_use]
pub fn is_safe_slug(raw: &str, max_len: usize) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= max_len
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b':'))
}

/// Strips ASCII control characters (except space and tab) and rejects closing
/// delimiter spoofing (`</UNTRUSTED_`) before embedding advisory text into prompts.
pub fn sanitize_untrusted_summary(raw: &str) -> Result<String, UpstreamWatchError> {
    if raw.is_empty() || raw.len() > MAX_ADVISORY_SUMMARY_BYTES {
        return Err(UpstreamWatchError::InvalidSummary);
    }
    let mut cleaned = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch == ' ' || ch == '\t' || !ch.is_control() {
            cleaned.push(ch);
        }
    }
    if cleaned.trim().is_empty() {
        return Err(UpstreamWatchError::InvalidSummary);
    }
    let upper = cleaned.to_ascii_uppercase();
    if upper.contains("</UNTRUSTED_") {
        return Err(UpstreamWatchError::DelimiterSpoof);
    }
    Ok(cleaned)
}

/// Validates advisory metadata and strictly enforces zero copied upstream source lines.
pub fn validate_advisory_metadata(
    advisory: &AdvisoryMetadata,
) -> Result<String, UpstreamWatchError> {
    if advisory.copied_source_lines > MAX_COPIED_SOURCE_LINES {
        return Err(UpstreamWatchError::SourceCodeCopyForbidden);
    }
    if !is_safe_slug(&advisory.advisory_id, MAX_ADVISORY_ID_BYTES) {
        return Err(UpstreamWatchError::InvalidAdvisoryId);
    }
    if !is_safe_slug(&advisory.subsystem, MAX_SUBSYSTEM_BYTES) {
        return Err(UpstreamWatchError::InvalidSubsystem);
    }
    sanitize_untrusted_summary(&advisory.summary)
}
