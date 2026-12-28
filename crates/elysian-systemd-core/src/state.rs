//! Checked pure state machines for unit active state, sub-state, and jobs.

use crate::UnitError;

/// Coarse lifecycle state of a unit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActiveState {
    /// Unit is stopped cleanly.
    Inactive,
    /// Unit is starting up.
    Activating,
    /// Unit is running or exited cleanly with `RemainAfterExit=yes`.
    Active,
    /// Unit is shutting down.
    Deactivating,
    /// Unit is reloading configuration.
    Reloading,
    /// Unit encountered a fatal error.
    Failed,
}

impl ActiveState {
    /// Short lowercase label matching conventional output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inactive => "inactive",
            Self::Activating => "activating",
            Self::Active => "active",
            Self::Deactivating => "deactivating",
            Self::Reloading => "reloading",
            Self::Failed => "failed",
        }
    }
}

/// Fine-grained sub-state of a managed service unit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubState {
    /// Stopped.
    Dead,
    /// Executing `ExecStartPre`.
    StartPre,
    /// Executing `ExecStart`.
    Start,
    /// Main process running.
    Running,
    /// Oneshot finished with `RemainAfterExit=yes`.
    Exited,
    /// Executing `ExecReload`.
    Reload,
    /// Executing `ExecStop`.
    Stop,
    /// Waiting for `SIGTERM` exit.
    StopSigterm,
    /// Escalated to `SIGKILL`.
    StopSigkill,
    /// Failed state.
    Failed,
    /// Waiting for restart backoff timer.
    AutoRestart,
}

/// Events driving [`transition_active_state`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnitEvent {
    /// Start job dispatched.
    Start,
    /// Readiness confirmed (`READY=1` or simple spawn).
    Ready,
    /// Reload job dispatched.
    Reload,
    /// Reload finished successfully.
    ReloadDone,
    /// Stop job dispatched.
    Stop,
    /// Process exited with status `0`.
    ExitedClean,
    /// Process crashed or timed out.
    Failure,
    /// Explicit `reset-failed` command.
    ResetFailed,
}

impl UnitEvent {
    /// Short lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Ready => "ready",
            Self::Reload => "reload",
            Self::ReloadDone => "reload-done",
            Self::Stop => "stop",
            Self::ExitedClean => "exited-clean",
            Self::Failure => "failure",
            Self::ResetFailed => "reset-failed",
        }
    }
}

/// Pure allocation-free transition kernel for [`ActiveState`].
#[must_use]
pub const fn next_active_state(from: ActiveState, event: UnitEvent) -> Option<ActiveState> {
    match (from, event) {
        (ActiveState::Inactive | ActiveState::Failed, UnitEvent::Start) => {
            Some(ActiveState::Activating)
        }
        (ActiveState::Activating, UnitEvent::Ready) => Some(ActiveState::Active),
        (ActiveState::Activating, UnitEvent::ExitedClean) => Some(ActiveState::Inactive),
        (ActiveState::Active, UnitEvent::Reload) => Some(ActiveState::Reloading),
        (ActiveState::Reloading, UnitEvent::ReloadDone) => Some(ActiveState::Active),
        (
            ActiveState::Active | ActiveState::Activating | ActiveState::Reloading,
            UnitEvent::Stop,
        ) => Some(ActiveState::Deactivating),
        (ActiveState::Active | ActiveState::Deactivating, UnitEvent::ExitedClean) => {
            Some(ActiveState::Inactive)
        }
        (
            ActiveState::Activating
            | ActiveState::Active
            | ActiveState::Reloading
            | ActiveState::Deactivating,
            UnitEvent::Failure,
        ) => Some(ActiveState::Failed),
        (ActiveState::Failed, UnitEvent::ResetFailed) => Some(ActiveState::Inactive),
        _ => None,
    }
}

/// Pure checked transition function for [`ActiveState`].
pub fn transition_active_state(
    from: ActiveState,
    event: UnitEvent,
) -> Result<ActiveState, UnitError> {
    next_active_state(from, event).ok_or(UnitError::InvalidTransition {
        machine: "active",
        from: from.as_str(),
        event: event.as_str(),
    })
}

/// Execution state of a queued transaction job.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JobState {
    /// Queued waiting on dependencies.
    Waiting,
    /// Actively executing.
    Running,
    /// Completed successfully (terminal).
    Done,
    /// Failed (terminal).
    Failed,
    /// Canceled before completion (terminal).
    Canceled,
}

impl JobState {
    /// Short lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::Running => "running",
            Self::Done => "done",
            Self::Failed => "failed",
            Self::Canceled => "canceled",
        }
    }

    /// Return `true` when no further state changes are legal.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Done | Self::Failed | Self::Canceled)
    }
}

/// Events driving [`transition_job_state`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JobEvent {
    /// Dispatch job execution.
    Dispatch,
    /// Job succeeded.
    Complete,
    /// Job failed.
    Fail,
    /// Job canceled.
    Cancel,
}

impl JobEvent {
    /// Short lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dispatch => "dispatch",
            Self::Complete => "complete",
            Self::Fail => "fail",
            Self::Cancel => "cancel",
        }
    }
}

/// Pure allocation-free transition kernel for [`JobState`].
#[must_use]
pub const fn next_job_state(from: JobState, event: JobEvent) -> Option<JobState> {
    if from.is_terminal() {
        return None;
    }
    match (from, event) {
        (JobState::Waiting, JobEvent::Dispatch) => Some(JobState::Running),
        (JobState::Waiting | JobState::Running, JobEvent::Cancel) => Some(JobState::Canceled),
        (JobState::Running, JobEvent::Complete) => Some(JobState::Done),
        (JobState::Running, JobEvent::Fail) => Some(JobState::Failed),
        _ => None,
    }
}

/// Pure checked transition function for [`JobState`].
pub fn transition_job_state(from: JobState, event: JobEvent) -> Result<JobState, UnitError> {
    next_job_state(from, event).ok_or(UnitError::InvalidTransition {
        machine: "job",
        from: from.as_str(),
        event: event.as_str(),
    })
}
