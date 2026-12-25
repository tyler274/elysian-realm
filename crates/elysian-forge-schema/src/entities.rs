//! Canonical database entity types for repositories, git refs, pull requests,
//! reviews, `irontomb-core`-compatible work items, CI runs, releases, and
//! external-forge provenance mappings.

use crate::untrusted::UntrustedText;

/// Stable numeric identifier scoped to a canonical entity table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntityId(pub u64);

/// Deterministic content digest used for idempotent mirror deduplication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ContentHash(pub u64);

/// Supported external forge providers linked to canonical entities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExternalForge {
    /// GitHub mirror target.
    GitHub,
    /// GitLab mirror target.
    GitLab,
    /// Codeberg mirror target.
    Codeberg,
    /// Local bare or test remote.
    Local,
}

/// Provenance link binding a canonical entity to its remote mirror identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalForgeRef {
    /// Remote forge kind.
    pub forge: ExternalForge,
    /// Provider-assigned opaque object identifier (for example PR number or IID).
    pub external_id: String,
    /// Canonical HTTPS URL of the remote object.
    pub external_url: String,
    /// Last canonical sync epoch acknowledged by this remote mapping.
    pub sync_epoch: u64,
    /// Content digest last mirrored to or observed from this remote object.
    pub last_synced_hash: ContentHash,
}

/// Canonical repository metadata record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repo {
    /// Primary key.
    pub id: EntityId,
    /// Owner namespace (for example `"tyler274"`).
    pub owner: String,
    /// Repository slug (for example `"elysian-realm"`).
    pub name: String,
    /// Default branch ref name (for example `"refs/heads/main"`).
    pub default_ref: String,
    /// Repository description text (isolated as display-only text).
    pub description: UntrustedText,
    /// Whether this repository is mirrored outward to external forges.
    pub mirror_outward: bool,
    /// Provenance mappings for remote mirrors.
    pub external_refs: Vec<ExternalForgeRef>,
}

/// Classification of a canonical git reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GitRefKind {
    /// Branch head (`refs/heads/*`).
    Branch,
    /// Annotated or lightweight tag (`refs/tags/*`).
    Tag,
    /// Pull-request virtual ref (`refs/pull/*`).
    PullRequest,
}

/// Canonical git reference snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitRef {
    /// Primary key.
    pub id: EntityId,
    /// Owning repository.
    pub repo_id: EntityId,
    /// Full ref name.
    pub full_name: String,
    /// Ref category.
    pub kind: GitRefKind,
    /// Hex-encoded object ID (SHA-1 or SHA-256).
    pub target_oid: String,
    /// True when direct non-fast-forward pushes are rejected.
    pub protected: bool,
}

/// Lifecycle state of a pull request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PrState {
    /// Open and accepting updates.
    Open,
    /// Draft work-in-progress.
    Draft,
    /// Merged into the base branch.
    Merged,
    /// Closed without merge.
    Closed,
}

/// Canonical pull request entity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullRequest {
    /// Primary key.
    pub id: EntityId,
    /// Owning repository.
    pub repo_id: EntityId,
    /// Per-repository sequential number.
    pub number: u64,
    /// Current lifecycle state.
    pub state: PrState,
    /// Title (isolated from control-plane execution).
    pub title: UntrustedText,
    /// Body markdown (isolated from control-plane execution).
    pub body: UntrustedText,
    /// Author login.
    pub author: String,
    /// Source branch or head ref name.
    pub head_ref: String,
    /// Head commit object ID.
    pub head_oid: String,
    /// Target base branch ref name.
    pub base_ref: String,
    /// Monotonic canonical sync epoch.
    pub sync_epoch: u64,
    /// Content hash for idempotent reconciliation.
    pub content_hash: ContentHash,
    /// Linked work-item ticket keys (for example `"DAB-1013"`).
    pub work_item_refs: Vec<String>,
    /// External mirror references.
    pub external_refs: Vec<ExternalForgeRef>,
}

/// Verdict attached to a code review.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReviewVerdict {
    /// Comment-only feedback.
    Comment,
    /// Explicit approval.
    Approved,
    /// Changes requested before merge.
    ChangesRequested,
}

/// Canonical pull-request review record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Review {
    /// Primary key.
    pub id: EntityId,
    /// Reviewed pull request.
    pub pull_request_id: EntityId,
    /// Reviewer login.
    pub reviewer: String,
    /// Reviewed commit object ID.
    pub commit_oid: String,
    /// Review verdict.
    pub verdict: ReviewVerdict,
    /// Review summary text (isolated from control-plane execution).
    pub body: UntrustedText,
    /// Creation timestamp (Unix epoch seconds).
    pub created_at_secs: u64,
}

/// Work-item category compatible with `irontomb-core` concepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WorkItemKind {
    /// General issue or feature request.
    Issue,
    /// Concrete engineering task.
    Task,
    /// Defect report.
    Bug,
    /// Multi-task tracking epic.
    Epic,
}

/// Workflow state compatible with `irontomb-core` issue states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WorkItemStatus {
    /// Triaged backlog item.
    Backlog,
    /// Ready for execution.
    Todo,
    /// Actively being worked.
    InProgress,
    /// Awaiting review or verification.
    InReview,
    /// Completed and verified.
    Done,
    /// Explicitly cancelled.
    Cancelled,
}

/// Relative scheduling priority for a work item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Priority {
    /// No explicit priority assigned.
    None,
    /// Low urgency.
    Low,
    /// Normal urgency.
    Medium,
    /// High urgency.
    High,
    /// Immediate blocker.
    Urgent,
}

/// Canonical issue/work-item entity compatible with `irontomb-core`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkItem {
    /// Primary key.
    pub id: EntityId,
    /// Stable human key (for example `"DAB-1013"`).
    pub key: String,
    /// Owning repository.
    pub repo_id: EntityId,
    /// Work-item kind.
    pub kind: WorkItemKind,
    /// Workflow status.
    pub status: WorkItemStatus,
    /// Priority level.
    pub priority: Priority,
    /// Title (isolated from control-plane execution).
    pub title: UntrustedText,
    /// Description (isolated from control-plane execution).
    pub body: UntrustedText,
    /// Optional milestone ID.
    pub milestone_id: Option<EntityId>,
    /// Applied label IDs.
    pub label_ids: Vec<EntityId>,
    /// Optional parent epic/work-item ID.
    pub parent_id: Option<EntityId>,
    /// Monotonic canonical sync epoch.
    pub sync_epoch: u64,
    /// Content hash for idempotent reconciliation.
    pub content_hash: ContentHash,
    /// External forge provenance links.
    pub external_refs: Vec<ExternalForgeRef>,
}

/// Grouping milestone for issues and pull requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Milestone {
    /// Primary key.
    pub id: EntityId,
    /// Owning repository.
    pub repo_id: EntityId,
    /// Milestone title (isolated display text).
    pub title: UntrustedText,
    /// Optional description (isolated display text).
    pub description: UntrustedText,
    /// Optional due timestamp (Unix epoch seconds).
    pub due_at_secs: Option<u64>,
    /// True once milestone is closed.
    pub closed: bool,
}

/// Tagging label scoped to a repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Label {
    /// Primary key.
    pub id: EntityId,
    /// Owning repository.
    pub repo_id: EntityId,
    /// Display name.
    pub name: String,
    /// RGB hex color without leading `'#'` (for example `"0052cc"`).
    pub color_hex: String,
    /// Optional description (isolated display text).
    pub description: UntrustedText,
}

/// Target entity attached to a comment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CommentTarget {
    /// Comment on a pull request.
    PullRequest(EntityId),
    /// Comment on a work item / issue.
    WorkItem(EntityId),
}

/// Canonical discussion comment entity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comment {
    /// Primary key.
    pub id: EntityId,
    /// Target PR or work item.
    pub target: CommentTarget,
    /// Author login.
    pub author: String,
    /// Comment body (always isolated from control-plane execution).
    pub body: UntrustedText,
    /// Creation timestamp (Unix epoch seconds).
    pub created_at_secs: u64,
    /// External mirror references.
    pub external_refs: Vec<ExternalForgeRef>,
}

/// Execution outcome of a CI run or check run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CiStatus {
    /// Waiting for an eligible runner.
    Queued,
    /// Currently executing.
    Running,
    /// Completed successfully.
    Success,
    /// Failed with errors.
    Failure,
    /// Cancelled before completion.
    Cancelled,
    /// Intentionally skipped.
    Skipped,
}

/// Canonical CI pipeline run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CiRun {
    /// Primary key.
    pub id: EntityId,
    /// Owning repository.
    pub repo_id: EntityId,
    /// Optional pull request associated with the run.
    pub pull_request_id: Option<EntityId>,
    /// Commit object ID tested.
    pub commit_oid: String,
    /// Triggering event name (for example `"push"` or `"pull_request"`).
    pub event_name: String,
    /// Workflow identifier.
    pub workflow_name: String,
    /// Overall pipeline status.
    pub status: CiStatus,
    /// Start timestamp (Unix epoch seconds).
    pub started_at_secs: u64,
    /// Completion timestamp, when finished.
    pub finished_at_secs: Option<u64>,
}

/// Individual job/check status within a [`CiRun`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckRun {
    /// Primary key.
    pub id: EntityId,
    /// Parent CI run.
    pub ci_run_id: EntityId,
    /// Job or gate name (for example `"verus"`, `"kani"`, `"miri"`).
    pub name: String,
    /// Job outcome.
    pub status: CiStatus,
    /// Human-readable summary (isolated display text).
    pub summary: UntrustedText,
    /// Optional external details URL.
    pub details_url: Option<String>,
}

/// Canonical release record tied to a git tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    /// Primary key.
    pub id: EntityId,
    /// Owning repository.
    pub repo_id: EntityId,
    /// Tag name (for example `"v0.2.0"`).
    pub tag_name: String,
    /// Release title (isolated display text).
    pub title: UntrustedText,
    /// Release notes (isolated display text).
    pub notes: UntrustedText,
    /// True if marked as a pre-release.
    pub prerelease: bool,
    /// True if not yet published.
    pub draft: bool,
    /// External forge provenance links.
    pub external_refs: Vec<ExternalForgeRef>,
}
