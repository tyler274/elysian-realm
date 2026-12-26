//! Pure-safe SemVer 2.0.0, Conventional Commit, workspace metadata,
//! topological publish-order, and release-gate latch library.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod commits;
pub mod latch;
pub mod manifest;
pub mod semver;
pub mod topo;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;

pub use commits::{
    BumpKind, ConventionalCommit, apply_min_bump, min_bump_from_commits, parse_commit,
};
pub use latch::{AtomicReleaseGateLatch, GateError, GatePhase, GateSnapshot};
pub use manifest::{
    CrateMeta, ManifestError, WorkspaceReport, check_no_em_dash, check_workspace_report,
    parse_crate_meta,
};
pub use semver::{PrereleaseId, SemVer, SemVerError, check_monotonic};
pub use topo::{CrateNode, TopoError, topo_publish_order};
