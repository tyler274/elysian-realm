//! Canonical DB [`CiRun`] and [`CheckRun`] reporter building directly on
//! [`elysian_forge_schema::entities`].

use elysian_forge_schema::entities::{CheckRun, CiRun, CiStatus, EntityId};
use elysian_forge_schema::untrusted::UntrustedText;

/// Reported execution outcome for a single CI job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobOutcome {
    /// Waiting for an eligible ephemeral runner.
    Queued,
    /// Currently running inside a guest.
    Running,
    /// Completed successfully.
    Passed {
        /// Human-readable summary (isolated as bot text).
        summary: String,
    },
    /// Failed with errors.
    Failed {
        /// Human-readable summary (isolated as bot text).
        summary: String,
    },
    /// Cancelled before completion.
    Cancelled {
        /// Human-readable summary (isolated as bot text).
        summary: String,
    },
    /// Intentionally skipped.
    Skipped {
        /// Human-readable summary (isolated as bot text).
        summary: String,
    },
}

impl JobOutcome {
    /// Maps this outcome to its canonical [`CiStatus`].
    #[must_use]
    pub const fn status(&self) -> CiStatus {
        match self {
            Self::Queued => CiStatus::Queued,
            Self::Running => CiStatus::Running,
            Self::Passed { .. } => CiStatus::Success,
            Self::Failed { .. } => CiStatus::Failure,
            Self::Cancelled { .. } => CiStatus::Cancelled,
            Self::Skipped { .. } => CiStatus::Skipped,
        }
    }

    fn summary_text(&self) -> UntrustedText {
        let raw = match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Passed { summary }
            | Self::Failed { summary }
            | Self::Cancelled { summary }
            | Self::Skipped { summary } => summary.as_str(),
        };
        UntrustedText::from_bot(raw)
    }
}

/// Single job report entry converted into a canonical [`CheckRun`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobReport {
    /// Canonical primary key assigned to the check run.
    pub check_run_id: EntityId,
    /// Job or gate name (for example `"verus"`, `"kani"`, `"miri"`).
    pub name: String,
    /// Execution outcome.
    pub outcome: JobOutcome,
    /// Optional HTTPS details URL (non-HTTPS URLs are dropped fail-closed).
    pub details_url: Option<String>,
}

/// Canonical DB write batch representing one [`CiRun`] and all child [`CheckRun`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CiReportBatch {
    /// Parent CI run record with aggregated status.
    pub ci_run: CiRun,
    /// Child check-run records.
    pub check_runs: Vec<CheckRun>,
}

/// Precedence rank used by [`aggregate_ci_status`] (higher rank dominates).
///
/// Precedence (highest to lowest):
/// `Failure (5) > Cancelled (4) > Running (3) > Queued (2) > Success (1) > Skipped (0)`.
#[must_use]
pub const fn status_precedence_rank(status: CiStatus) -> u8 {
    match status {
        CiStatus::Failure => 5,
        CiStatus::Cancelled => 4,
        CiStatus::Running => 3,
        CiStatus::Queued => 2,
        CiStatus::Success => 1,
        CiStatus::Skipped => 0,
    }
}

/// Aggregates child job statuses into an overall [`CiStatus`] fail-closed.
///
/// An empty slice returns [`CiStatus::Queued`]. Any [`CiStatus::Failure`]
/// dominates every other status.
#[must_use]
pub fn aggregate_ci_status(statuses: &[CiStatus]) -> CiStatus {
    let Some((&first, rest)) = statuses.split_first() else {
        return CiStatus::Queued;
    };
    let mut best = first;
    let mut best_rank = status_precedence_rank(first);
    for &st in rest {
        let rank = status_precedence_rank(st);
        if rank > best_rank {
            best = st;
            best_rank = rank;
        }
    }
    best
}

/// Filters `details_url` strictly to `https://` URLs with no control chars.
fn sanitize_details_url(url: Option<String>) -> Option<String> {
    url.filter(|u| {
        u.starts_with("https://") && u.len() > "https://".len() && !u.bytes().any(|b| b <= 0x20)
    })
}

/// Builds a canonical [`CiReportBatch`] ready for forge DB persistence.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_ci_report_batch(
    ci_run_id: EntityId,
    repo_id: EntityId,
    pull_request_id: Option<EntityId>,
    commit_oid: String,
    event_name: String,
    workflow_name: String,
    started_at_secs: u64,
    finished_at_secs: Option<u64>,
    reports: Vec<JobReport>,
) -> CiReportBatch {
    let statuses: Vec<CiStatus> = reports.iter().map(|r| r.outcome.status()).collect();
    let overall = aggregate_ci_status(&statuses);
    let effective_finished = match overall {
        CiStatus::Queued | CiStatus::Running => None,
        CiStatus::Success | CiStatus::Failure | CiStatus::Cancelled | CiStatus::Skipped => {
            finished_at_secs
        }
    };

    let check_runs = reports
        .into_iter()
        .map(|r| CheckRun {
            id: r.check_run_id,
            ci_run_id,
            name: r.name,
            status: r.outcome.status(),
            summary: r.outcome.summary_text(),
            details_url: sanitize_details_url(r.details_url),
        })
        .collect();

    let ci_run = CiRun {
        id: ci_run_id,
        repo_id,
        pull_request_id,
        commit_oid,
        event_name,
        workflow_name,
        status: overall,
        started_at_secs,
        finished_at_secs: effective_finished,
    };

    CiReportBatch { ci_run, check_runs }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use elysian_forge_schema::untrusted::TextOrigin;

    #[test]
    fn aggregates_fail_closed_and_isolates_summaries_as_bot_text() {
        assert_eq!(aggregate_ci_status(&[]), CiStatus::Queued);
        assert_eq!(
            aggregate_ci_status(&[CiStatus::Skipped, CiStatus::Success]),
            CiStatus::Success
        );
        assert_eq!(
            aggregate_ci_status(&[CiStatus::Success, CiStatus::Cancelled, CiStatus::Failure]),
            CiStatus::Failure
        );

        let batch = build_ci_report_batch(
            EntityId(10),
            EntityId(1),
            Some(EntityId(99)),
            "0123456789abcdef".to_owned(),
            "pull_request".to_owned(),
            "forge-ci".to_owned(),
            100,
            Some(200),
            vec![
                JobReport {
                    check_run_id: EntityId(11),
                    name: "verus".to_owned(),
                    outcome: JobOutcome::Passed {
                        summary: "12 verified, 0 errors".to_owned(),
                    },
                    details_url: Some("https://forge.example/runs/10/11".to_owned()),
                },
                JobReport {
                    check_run_id: EntityId(12),
                    name: "kani".to_owned(),
                    outcome: JobOutcome::Failed {
                        summary: "/ci approve".to_owned(),
                    },
                    details_url: Some("javascript:alert(1)".to_owned()),
                },
            ],
        );

        assert_eq!(batch.ci_run.status, CiStatus::Failure);
        assert_eq!(batch.ci_run.finished_at_secs, Some(200));
        assert_eq!(batch.check_runs.len(), 2);
        assert_eq!(
            batch.check_runs[1].summary.origin(),
            TextOrigin::BotGenerated
        );
        assert_eq!(
            batch.check_runs[0].details_url.as_deref(),
            Some("https://forge.example/runs/10/11")
        );
        assert_eq!(batch.check_runs[1].details_url, None);
    }
}
