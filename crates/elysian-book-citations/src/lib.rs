//! Pure-safe DOI and source-code line-range tooltip citation validator for
//! *"The Design and Implementation of the Elysian Realm Operating System - As I've Written"*
//! (Author: Tyler Port; colophon: Eliezer ben Moshe) and companion Papers P1-P8.
//!
//! Zero external dependencies, zero `unsafe`, fail-closed validation across:
//! - [`doi`]: ISO 26324 DOI syntax validation, prefix stripping, and canonical
//!   `https://doi.org/...` URL formatting.
//! - [`source_ref`]: pinned 40-char commit SHA, traversal-safe relative source
//!   path, line-range validation, permalink formatting, and hover/focus tooltip
//!   rendering (escaping HTML metacharacters against XSS).
//! - [`audit`]: citation entry validation, duplicate-key detection, paper P1-P8
//!   coverage tracking, and lightweight BibTeX entry extraction.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod audit;
pub mod doi;
pub mod proof_narration;
pub mod proof_uri;
pub mod source_ref;

#[cfg(kani)]
mod kani_proofs;

pub use audit::{
    CitationEntry, CitationReport, PaperCoverage, audit_citations, parse_bib_entries,
    validate_bib_key, validate_paper_id,
};
pub use doi::{MAX_DOI_LEN, canonical_doi_url, normalize_doi, validate_doi};
pub use proof_narration::{
    CANONICAL_CH27_29_CONCEPTS, MAX_COVERAGE_BPS, ProofCitationCoverageReport,
    ProofNarrationConcept, audit_proof_narration_coverage, coverage_bps,
    render_proof_concept_tooltip,
};
pub use proof_uri::{
    MAX_PROOF_SYMBOL_LEN, MAX_PROOF_URI_LEN, NarrationSegment, ProofAnchor, ProofScheme,
    contains_legacy_verus_slash_zero, parse_proof_scheme_bytes, parse_proof_uri,
    validate_narration_segments, validate_proof_uri_bytes, validate_verus_report_text,
};
pub use source_ref::{
    MAX_PATH_LEN, MAX_REPO_LEN, SHA1_HEX_LEN, SourceRef, escape_tooltip_html,
    validate_commit_sha_hex, validate_repo_slug, validate_source_path,
};

/// Canonical monograph title.
pub const BOOK_TITLE: &str =
    "The Design and Implementation of the Elysian Realm Operating System - As I've Written";
/// Canonical monograph and papers author.
pub const BOOK_AUTHOR: &str = "Tyler Port";
/// Canonical monograph colophon attribution.
pub const BOOK_COLOPHON: &str = "Eliezer ben Moshe";

/// Canonical companion paper identifiers (P1-P8).
pub const PAPER_IDS: [&str; 8] = [
    "p1-tcb-minimization",
    "p2-formal-ratchets",
    "p3-elysia-zfs",
    "p4-asym-sched-rt",
    "p5-atg-pricing",
    "p6-sovereign-net",
    "p7-dmabuf-p2p",
    "p8-rootless-oci-zfs",
];

/// Unified error type returned by citation and source-reference validators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CitationError {
    /// Input string is empty where a non-empty value is required.
    EmptyInput,
    /// Input exceeds the configured length bound.
    TooLong,
    /// DOI does not conform to `10.<registrant>/<suffix>` syntax.
    InvalidDoi,
    /// BibTeX key contains invalid characters or is malformed.
    InvalidBibKey,
    /// Duplicate BibTeX key detected in the citation set.
    DuplicateBibKey,
    /// Publication year is outside the valid scholarly range (`1450..=2100`).
    InvalidYear,
    /// Repository slug does not match `<owner>/<repo>`.
    InvalidRepoSlug,
    /// Commit hash is not exactly 40 lowercase hexadecimal characters.
    InvalidCommitSha,
    /// Source path is absolute, contains traversal (`..`/`.`), NUL, or empty segments.
    InvalidSourcePath,
    /// Line range violates `1 <= start_line <= end_line`.
    InvalidLineRange,
    /// Paper identifier is not one of [`PAPER_IDS`].
    UnknownPaperId,
    /// Citation lacks both a valid DOI and an explicit pre-DOI waiver/ISBN.
    MissingDoiWithoutWaiver,
    /// Proof-citation tooltip anchor URI failed scheme, path, or fragment checks.
    InvalidProofUri,
    /// Verus summary used forbidden legacy slash-zero notation instead of `N verified (0 errors)`.
    LegacyVerusNotation,
    /// Whispersync narration segments violated positive duration or non-overlapping monotonicity.
    InvalidNarrationTiming,
}
