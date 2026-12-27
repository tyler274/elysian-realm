//! Pure-safe SemVer 2.0.0, Conventional Commit, workspace metadata,
//! topological publish-order, and release-gate latch library.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod commits;
pub mod crates_io_burst;
pub mod latch;
pub mod manifest;
pub mod semver;
pub mod tiers;
pub mod topo;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;

pub use commits::{
    BumpKind, ConventionalCommit, apply_min_bump, min_bump_from_commits, parse_commit,
};
pub use crates_io_burst::{
    AtomicBurstLedger, BurstError, BurstLedgerSnapshot, BurstPlanItem, DEFAULT_BURST_SIZE,
    DEFAULT_RETRY_AFTER_SECS, MAX_BURST_SIZE, MAX_RETRY_AFTER_SECS, MAX_STDERR_SCAN_BYTES,
    MAX_TIER_INDEX, OidcPublisherEntry, StackRepo, build_oidc_publisher_checklist,
    parse_http_429_retry_after, plan_bursts, should_skip_already_published,
    validate_in_memory_token,
};
pub use latch::{AtomicReleaseGateLatch, GateError, GatePhase, GateSnapshot};
pub use manifest::{
    CrateMeta, ManifestError, WorkspaceReport, check_no_em_dash, check_workspace_report,
    parse_crate_meta,
};
pub use semver::{PrereleaseId, SemVer, SemVerError, check_monotonic};
pub use tiers::{
    PUBLISH_TIERS_SCHEMA, PublishTierManifest, PublishableCrate, TierValidationReport,
    WorkspaceMemberInfo, parse_member_info, parse_publish_tiers, parse_workspace_members,
    validate_workspace_tiers,
};
pub use topo::{CrateNode, TopoError, topo_publish_order};
