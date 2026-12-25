//! Self-hosted Forge CI (`irontomb` + `ElyLD` + `ElyMalloc`) pipeline runner,
//! lock-free monotonic stage latch, and deterministic JSON report emitter.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU8, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU8, Ordering};

use crate::catalog::{CatalogError, CatalogSnapshot, CatalogSummary, validate_catalog_schema};
use crate::cue::{CueError, CueSpec, validate_cue_sequence};
use crate::fictionary::{
    CitationRecord, FictionaryEntry, FictionaryError, FictionarySummary, validate_fictionary_dag,
};

/// Maximum wall-clock timeout permitted for a Forge CI build profile (2 hours).
pub const MAX_PIPELINE_WALL_SECS: u64 = 7_200;
/// JSON report schema version.
pub const REPORT_SCHEMA_VERSION: u32 = 1;

/// Monotonic pipeline stage codes stored inside [`PipelineLatch`].
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PipelineStage {
    /// Initial state prior to ingestion.
    Pending = 0,
    /// Offline fixtures ingested.
    Ingested = 1,
    /// SeaORM/SQLite catalog schema validated.
    CatalogOk = 2,
    /// Music cue timing/loop/crossfade validated.
    CuesOk = 3,
    /// Fictionary cross-reference DAG and citations validated.
    FictionaryOk = 4,
    /// Self-hosted Forge CI build profile validated.
    ForgeProfileOk = 5,
    /// Terminal success state (all stages passed).
    Passed = 6,
    /// Terminal absorbing failure state.
    Failed = 7,
}

impl PipelineStage {
    /// Converts a raw byte into a [`PipelineStage`], returning `None` if invalid.
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Pending),
            1 => Some(Self::Ingested),
            2 => Some(Self::CatalogOk),
            3 => Some(Self::CuesOk),
            4 => Some(Self::FictionaryOk),
            5 => Some(Self::ForgeProfileOk),
            6 => Some(Self::Passed),
            7 => Some(Self::Failed),
            _ => None,
        }
    }
}

/// Pure scalar transition guard for [`PipelineLatch`].
///
/// Allows strictly single-step forward progress `0 -> 1 -> ... -> 6`, or
/// transition into terminal `Failed (7)` from any non-terminal state `< 6`.
/// Terminal states `Passed (6)` and `Failed (7)` never transition.
#[must_use]
pub const fn stage_transition_valid(from: u8, to: u8) -> bool {
    if from >= PipelineStage::Passed as u8 {
        return false;
    }
    if to == PipelineStage::Failed as u8 {
        return true;
    }
    to <= PipelineStage::Passed as u8 && to == from + 1
}

/// Lock-free monotonic stage latch ensuring strictly ordered progression and
/// absorbing terminal states (`Passed` and `Failed`).
pub struct PipelineLatch {
    state: AtomicU8,
}

impl Default for PipelineLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl PipelineLatch {
    /// Creates a new latch in [`PipelineStage::Pending`].
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(PipelineStage::Pending as u8),
        }
    }

    /// Creates a new latch in [`PipelineStage::Pending`] under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(PipelineStage::Pending as u8),
        }
    }

    /// Reads the current stage with `Acquire` ordering.
    #[must_use]
    pub fn stage(&self) -> PipelineStage {
        PipelineStage::from_u8(self.state.load(Ordering::Acquire)).unwrap_or(PipelineStage::Failed)
    }

    /// Attempts a single atomic transition to `next` using an `AcqRel`/`Acquire` CAS loop.
    #[must_use]
    pub fn transition(&self, next: PipelineStage) -> bool {
        let target = next as u8;
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if !stage_transition_valid(cur, target) {
                return false;
            }
            match self
                .state
                .compare_exchange_weak(cur, target, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Forces transition into the absorbing [`PipelineStage::Failed`] state
    /// unless already in a terminal state.
    #[must_use]
    pub fn fail(&self) -> bool {
        self.transition(PipelineStage::Failed)
    }
}

/// Self-hosted Forge CI build profile targeting `irontomb` + `ElyLD` + `ElyMalloc`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForgeBuildProfile {
    /// Forge repository identifier (for example `"tyler274/hsrforge"`).
    pub repo_ref: String,
    /// Forge engine name (must be `"irontomb"`).
    pub forge_engine: String,
    /// Linker identifier (must be `"elyld"`).
    pub linker: String,
    /// Allocator identifier (must be `"elymalloc"`).
    pub allocator: String,
    /// Reproducible offline build requirement.
    pub reproducible: bool,
    /// Enforce sandboxed zero-network execution during CI build.
    pub no_network: bool,
    /// Bounded wall-clock timeout in seconds (`1..=MAX_PIPELINE_WALL_SECS`).
    pub max_wall_secs: u64,
    /// Expected number of deterministic build artifacts (> 0).
    pub expected_artifact_count: u32,
}

/// Fail-closed Forge CI profile validation error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForgeProfileError {
    /// Repository ref was empty or contained shell metacharacters / control bytes.
    InvalidRepoRef,
    /// Forge engine did not match `"irontomb"`.
    UnsupportedForge,
    /// Linker did not match `"elyld"`.
    UnsupportedLinker,
    /// Allocator did not match `"elymalloc"`.
    UnsupportedAllocator,
    /// Build was not marked reproducible or allowed network access.
    NonReproducibleOrOnline,
    /// Timeout was zero or exceeded [`MAX_PIPELINE_WALL_SECS`].
    InvalidTimeout,
    /// Expected artifact count was zero.
    ZeroArtifacts,
}

/// Pure scalar predicate verifying Forge build profile numeric/policy bounds.
#[must_use]
pub const fn forge_profile_policy_valid(
    reproducible: bool,
    no_network: bool,
    max_wall_secs: u64,
    expected_artifact_count: u32,
) -> bool {
    reproducible
        && no_network
        && max_wall_secs > 0
        && max_wall_secs <= MAX_PIPELINE_WALL_SECS
        && expected_artifact_count > 0
}

fn is_safe_repo_ref(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    if bytes.iter().any(|&b| {
        b <= 0x20
            || b == 0x7f
            || matches!(
                b,
                b';' | b'|' | b'&' | b'`' | b'$' | b'<' | b'>' | b'\\' | b'"' | b'\''
            )
    }) {
        return false;
    }
    raw.split('/').count() == 2
        && raw
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// Validates a [`ForgeBuildProfile`] against strict offline reproducible policy.
pub fn validate_forge_profile(profile: &ForgeBuildProfile) -> Result<(), ForgeProfileError> {
    if !is_safe_repo_ref(&profile.repo_ref) {
        return Err(ForgeProfileError::InvalidRepoRef);
    }
    if profile.forge_engine != "irontomb" {
        return Err(ForgeProfileError::UnsupportedForge);
    }
    if profile.linker != "elyld" {
        return Err(ForgeProfileError::UnsupportedLinker);
    }
    if profile.allocator != "elymalloc" {
        return Err(ForgeProfileError::UnsupportedAllocator);
    }
    if !profile.reproducible || !profile.no_network {
        return Err(ForgeProfileError::NonReproducibleOrOnline);
    }
    if profile.max_wall_secs == 0 || profile.max_wall_secs > MAX_PIPELINE_WALL_SECS {
        return Err(ForgeProfileError::InvalidTimeout);
    }
    if profile.expected_artifact_count == 0 {
        return Err(ForgeProfileError::ZeroArtifacts);
    }
    debug_assert!(forge_profile_policy_valid(
        profile.reproducible,
        profile.no_network,
        profile.max_wall_secs,
        profile.expected_artifact_count,
    ));
    Ok(())
}

/// Complete offline fixture consumed by [`run_hsrforge_oracle`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleFixture {
    /// SeaORM/SQLite catalog snapshot.
    pub catalog: CatalogSnapshot,
    /// Music cues paired with their owning track durations.
    pub cues: Vec<CueSpec>,
    /// Whether overlapping cues on the same track are allowed.
    pub allow_cue_overlap: bool,
    /// Fictionary cross-reference entries.
    pub fictionary_entries: Vec<FictionaryEntry>,
    /// Citation records anchored to entries and media assets.
    pub citations: Vec<CitationRecord>,
    /// Whether all citations must be independently verified.
    pub require_verified_citations: bool,
    /// Self-hosted Forge CI build profile.
    pub forge_profile: ForgeBuildProfile,
}

/// Top-level oracle failure cause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OracleFailure {
    /// Catalog validation failed.
    Catalog(CatalogError),
    /// Music cue validation failed.
    Cue(CueError),
    /// Fictionary DAG or citation validation failed.
    Fictionary(FictionaryError),
    /// Self-hosted Forge CI profile validation failed.
    ForgeProfile(ForgeProfileError),
}

/// Deterministic end-to-end result produced by [`run_hsrforge_oracle`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleReport {
    /// Schema version of this JSON report.
    pub report_schema_version: u32,
    /// Final absorbing stage reached by the internal [`PipelineLatch`].
    pub final_stage: PipelineStage,
    /// Overall pass/fail verdict.
    pub passed: bool,
    /// Validated catalog summary when catalog checks succeeded.
    pub catalog: Option<CatalogSummary>,
    /// Validated cue count when cue checks succeeded.
    pub cue_count: usize,
    /// Validated fictionary summary when DAG checks succeeded.
    pub fictionary: Option<FictionarySummary>,
    /// First blocking failure when `passed == false`.
    pub failure: Option<OracleFailure>,
}

/// Executes the full fail-closed `hsrforge` end-to-end pipeline oracle over `fixture`.
#[must_use]
pub fn run_hsrforge_oracle(fixture: &OracleFixture) -> OracleReport {
    let latch = PipelineLatch::new();
    let _ = latch.transition(PipelineStage::Ingested);

    let catalog_summary = match validate_catalog_schema(&fixture.catalog) {
        Ok(summary) => {
            let _ = latch.transition(PipelineStage::CatalogOk);
            summary
        }
        Err(err) => {
            let _ = latch.fail();
            return OracleReport {
                report_schema_version: REPORT_SCHEMA_VERSION,
                final_stage: latch.stage(),
                passed: false,
                catalog: None,
                cue_count: 0,
                fictionary: None,
                failure: Some(OracleFailure::Catalog(err)),
            };
        }
    };

    // Group cues by track ID and validate each cue against its parent track duration.
    let mut track_ids: BTreeSet<u32> = BTreeSet::new();
    for track in &fixture.catalog.tracks {
        track_ids.insert(track.id);
    }
    for &track_id in &track_ids {
        let Some(track) = fixture.catalog.tracks.iter().find(|t| t.id == track_id) else {
            continue;
        };
        let track_cues: Vec<CueSpec> = fixture
            .cues
            .iter()
            .copied()
            .filter(|c| c.track_id == track_id)
            .collect();
        if let Err(err) =
            validate_cue_sequence(&track_cues, track.duration_ms, fixture.allow_cue_overlap)
        {
            let _ = latch.fail();
            return OracleReport {
                report_schema_version: REPORT_SCHEMA_VERSION,
                final_stage: latch.stage(),
                passed: false,
                catalog: Some(catalog_summary),
                cue_count: 0,
                fictionary: None,
                failure: Some(OracleFailure::Cue(err)),
            };
        }
    }
    if fixture
        .cues
        .iter()
        .any(|c| !track_ids.contains(&c.track_id))
    {
        let _ = latch.fail();
        return OracleReport {
            report_schema_version: REPORT_SCHEMA_VERSION,
            final_stage: latch.stage(),
            passed: false,
            catalog: Some(catalog_summary),
            cue_count: 0,
            fictionary: None,
            failure: Some(OracleFailure::Catalog(CatalogError::DanglingForeignKey)),
        };
    }
    let _ = latch.transition(PipelineStage::CuesOk);

    let asset_ids: BTreeSet<u32> = fixture.catalog.assets.iter().map(|a| a.id).collect();
    let fictionary_summary = match validate_fictionary_dag(
        &fixture.fictionary_entries,
        &fixture.citations,
        &asset_ids,
        fixture.require_verified_citations,
    ) {
        Ok(summary) => {
            let _ = latch.transition(PipelineStage::FictionaryOk);
            summary
        }
        Err(err) => {
            let _ = latch.fail();
            return OracleReport {
                report_schema_version: REPORT_SCHEMA_VERSION,
                final_stage: latch.stage(),
                passed: false,
                catalog: Some(catalog_summary),
                cue_count: fixture.cues.len(),
                fictionary: None,
                failure: Some(OracleFailure::Fictionary(err)),
            };
        }
    };

    if let Err(err) = validate_forge_profile(&fixture.forge_profile) {
        let _ = latch.fail();
        return OracleReport {
            report_schema_version: REPORT_SCHEMA_VERSION,
            final_stage: latch.stage(),
            passed: false,
            catalog: Some(catalog_summary),
            cue_count: fixture.cues.len(),
            fictionary: Some(fictionary_summary),
            failure: Some(OracleFailure::ForgeProfile(err)),
        };
    }
    let _ = latch.transition(PipelineStage::ForgeProfileOk);
    let _ = latch.transition(PipelineStage::Passed);

    OracleReport {
        report_schema_version: REPORT_SCHEMA_VERSION,
        final_stage: latch.stage(),
        passed: true,
        catalog: Some(catalog_summary),
        cue_count: fixture.cues.len(),
        fictionary: Some(fictionary_summary),
        failure: None,
    }
}

fn json_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Renders an [`OracleReport`] as a deterministic single-line JSON document.
#[must_use]
pub fn render_report_json(report: &OracleReport) -> String {
    let stage = match report.final_stage {
        PipelineStage::Pending => "pending",
        PipelineStage::Ingested => "ingested",
        PipelineStage::CatalogOk => "catalog_ok",
        PipelineStage::CuesOk => "cues_ok",
        PipelineStage::FictionaryOk => "fictionary_ok",
        PipelineStage::ForgeProfileOk => "forge_profile_ok",
        PipelineStage::Passed => "passed",
        PipelineStage::Failed => "failed",
    };
    let fingerprint = report.catalog.as_ref().map_or(0, |c| c.fingerprint);
    let nodes = report.fictionary.as_ref().map_or(0, |f| f.node_count);
    let edges = report.fictionary.as_ref().map_or(0, |f| f.edge_count);
    let failure = report.failure.map_or_else(
        || String::from("null"),
        |f| format!("\"{}\"", json_escape(&format!("{f:?}"))),
    );
    format!(
        "{{\"schema\":{},\"stage\":\"{}\",\"passed\":{},\"catalog_fingerprint\":\"{:016x}\",\"cues\":{},\"dag_nodes\":{},\"dag_edges\":{},\"failure\":{}}}",
        report.report_schema_version,
        stage,
        report.passed,
        fingerprint,
        report.cue_count,
        nodes,
        edges,
        failure,
    )
}
