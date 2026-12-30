//! Lock-free job state ledger with strict single-winner CAS claiming and
//! absorbing terminal states (`Pending -> Running -> {Done, Failed}`).

#[cfg(not(feature = "loom"))]
use std::sync::atomic::{AtomicU8, Ordering};

#[cfg(feature = "loom")]
use loom::sync::atomic::{AtomicU8, Ordering};

/// Encoded state value for a pending job slot.
pub const JOB_PENDING: u8 = 0;
/// Encoded state value for a running job slot.
pub const JOB_RUNNING: u8 = 1;
/// Encoded state value for a completed job slot.
pub const JOB_DONE: u8 = 2;
/// Encoded state value for a failed job slot.
pub const JOB_FAILED: u8 = 3;

/// Typed state of a single scheduled build job slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobState {
    /// Not yet claimed by any worker.
    Pending,
    /// Claimed by exactly one worker and in progress.
    Running,
    /// Completed successfully (absorbing terminal state).
    Done,
    /// Completed with error (absorbing terminal state).
    Failed,
}

impl JobState {
    /// Decode a raw atomic byte into a [`JobState`].
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            JOB_PENDING => Self::Pending,
            JOB_RUNNING => Self::Running,
            JOB_DONE => Self::Done,
            _ => Self::Failed,
        }
    }

    /// Encode this state as its raw atomic byte representation.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Pending => JOB_PENDING,
            Self::Running => JOB_RUNNING,
            Self::Done => JOB_DONE,
            Self::Failed => JOB_FAILED,
        }
    }

    /// Returns `true` iff this state is absorbing (`Done` or `Failed`).
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Done | Self::Failed)
    }

    /// Returns `true` iff transitioning from `self` to `next` is valid.
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Pending, Self::Running)
                | (Self::Running, Self::Done)
                | (Self::Running, Self::Failed)
        )
    }
}

/// Snapshot counts across all slots of a [`JobLedger`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct JobSummary {
    /// Slots still in [`JobState::Pending`].
    pub pending: usize,
    /// Slots currently in [`JobState::Running`].
    pub running: usize,
    /// Slots finalized in [`JobState::Done`].
    pub done: usize,
    /// Slots finalized in [`JobState::Failed`].
    pub failed: usize,
}

impl JobSummary {
    /// Total number of slots counted in this summary.
    #[must_use]
    pub const fn total(self) -> usize {
        self.pending + self.running + self.done + self.failed
    }
}

/// Fixed-capacity lock-free ledger tracking `N` derivation job slots.
pub struct JobLedger<const N: usize> {
    slots: [AtomicU8; N],
}

impl<const N: usize> Default for JobLedger<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> JobLedger<N> {
    /// Construct a new ledger with every slot initialized to [`JobState::Pending`].
    #[cfg(not(feature = "loom"))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { AtomicU8::new(JOB_PENDING) }; N],
        }
    }

    /// Construct a new ledger under Loom with every slot initialized to [`JobState::Pending`].
    #[cfg(feature = "loom")]
    #[must_use]
    pub fn new() -> Self {
        Self {
            slots: std::array::from_fn(|_| AtomicU8::new(JOB_PENDING)),
        }
    }

    /// Number of slots in this ledger.
    #[must_use]
    pub const fn len(&self) -> usize {
        N
    }

    /// Returns `true` iff this ledger has zero slots.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        N == 0
    }

    /// Read the current state of slot `idx`, or `None` if out of bounds.
    #[must_use]
    pub fn state(&self, idx: usize) -> Option<JobState> {
        self.slots
            .get(idx)
            .map(|s| JobState::from_raw(s.load(Ordering::Acquire)))
    }

    /// Attempt to atomically claim slot `idx` (`Pending -> Running`).
    ///
    /// Returns `true` strictly for the single winning claimant.
    #[must_use]
    pub fn try_claim(&self, idx: usize) -> bool {
        let Some(slot) = self.slots.get(idx) else {
            return false;
        };
        slot.compare_exchange(
            JOB_PENDING,
            JOB_RUNNING,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_ok()
    }

    /// Attempt to transition a claimed slot `idx` from `Running` to `Done`.
    #[must_use]
    pub fn mark_done(&self, idx: usize) -> bool {
        self.finish(idx, JOB_DONE)
    }

    /// Attempt to transition a claimed slot `idx` from `Running` to `Failed`.
    #[must_use]
    pub fn mark_failed(&self, idx: usize) -> bool {
        self.finish(idx, JOB_FAILED)
    }

    fn finish(&self, idx: usize, target: u8) -> bool {
        let Some(slot) = self.slots.get(idx) else {
            return false;
        };
        slot.compare_exchange(JOB_RUNNING, target, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Compute a point-in-time summary across all `N` slots.
    #[must_use]
    pub fn summary(&self) -> JobSummary {
        let mut s = JobSummary::default();
        for slot in &self.slots {
            match JobState::from_raw(slot.load(Ordering::Acquire)) {
                JobState::Pending => s.pending += 1,
                JobState::Running => s.running += 1,
                JobState::Done => s.done += 1,
                JobState::Failed => s.failed += 1,
            }
        }
        s
    }
}
