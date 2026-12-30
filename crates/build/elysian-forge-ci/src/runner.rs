//! Ephemeral Firecracker/QEMU KVM runner lifecycle state machine with
//! cancellation-during-cleanup handling, retained-resource ownership on failed
//! teardown, and a lock-free [`AtomicRunnerFence`].

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};
#[cfg(not(all(test, loom)))]
use std::sync::atomic::{AtomicU64, Ordering};

/// Maximum runner wall-clock timeout in seconds (2 hours).
pub const MAX_RUNNER_TIMEOUT_SECS: u64 = 7_200;

/// State tag: idle, no guest provisioned.
pub const STATE_IDLE: u8 = 0;
/// State tag: provisioning ephemeral rootfs, snapshot, and microVM.
pub const STATE_PROVISIONING: u8 = 1;
/// State tag: guest running job steps.
pub const STATE_RUNNING: u8 = 2;
/// State tag: cancellation requested while provisioning or running.
pub const STATE_CANCELLING: u8 = 3;
/// State tag: tearing down guest, tap device, and ephemeral ZFS clone.
pub const STATE_CLEANING_UP: u8 = 4;
/// State tag: all ephemeral resources verified torn down (absorbing).
pub const STATE_TORN_DOWN: u8 = 5;

/// Event tag: start provisioning.
pub const EVENT_PROVISION: u8 = 0;
/// Event tag: guest finished booting.
pub const EVENT_BOOTED: u8 = 1;
/// Event tag: cancel requested (idempotent during cleanup/teardown).
pub const EVENT_CANCEL: u8 = 2;
/// Event tag: job process exited inside guest.
pub const EVENT_JOB_EXITED: u8 = 3;
/// Event tag: cleanup verified complete.
pub const EVENT_CLEANUP_COMPLETED: u8 = 4;
/// Event tag: cleanup failed; resource must remain retained for retry.
pub const EVENT_CLEANUP_FAILED: u8 = 5;

/// Ephemeral virtualization backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RunnerBackend {
    /// Firecracker microVM via KVM.
    FirecrackerKvm,
    /// QEMU KVM guest.
    QemuKvm,
}

/// Lifecycle state of an ephemeral CI runner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum RunnerState {
    /// Waiting to be provisioned.
    Idle = STATE_IDLE,
    /// Provisioning guest resources.
    Provisioning = STATE_PROVISIONING,
    /// Executing workflow steps.
    Running = STATE_RUNNING,
    /// Cancellation requested; waiting to transition through cleanup.
    Cancelling = STATE_CANCELLING,
    /// Executing or retrying teardown cleanup.
    CleaningUp = STATE_CLEANING_UP,
    /// All ephemeral resources torn down (terminal absorbing state).
    TornDown = STATE_TORN_DOWN,
}

impl RunnerState {
    /// Converts a compact state tag into a [`RunnerState`].
    #[must_use]
    pub const fn from_u8(tag: u8) -> Option<Self> {
        match tag {
            STATE_IDLE => Some(Self::Idle),
            STATE_PROVISIONING => Some(Self::Provisioning),
            STATE_RUNNING => Some(Self::Running),
            STATE_CANCELLING => Some(Self::Cancelling),
            STATE_CLEANING_UP => Some(Self::CleaningUp),
            STATE_TORN_DOWN => Some(Self::TornDown),
            _ => None,
        }
    }

    /// Returns the compact numeric tag.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Lifecycle event applied to a [`RunnerMachine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RunnerEvent {
    /// Begin ephemeral VM provisioning.
    Provision,
    /// Guest booted and started the job runner agent.
    Booted,
    /// External cancellation signal received.
    Cancel,
    /// Guest job finished with exit code.
    JobExited {
        /// Process exit code reported by the guest runner.
        exit_code: i32,
    },
    /// Cleanup verified complete and all guest/ZFS resources released.
    CleanupCompleted,
    /// Cleanup attempt failed; ownership must be retained for retry.
    CleanupFailed,
}

impl RunnerEvent {
    /// Returns the compact event tag matching [`next_runner_state`].
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Provision => EVENT_PROVISION,
            Self::Booted => EVENT_BOOTED,
            Self::Cancel => EVENT_CANCEL,
            Self::JobExited { .. } => EVENT_JOB_EXITED,
            Self::CleanupCompleted => EVENT_CLEANUP_COMPLETED,
            Self::CleanupFailed => EVENT_CLEANUP_FAILED,
        }
    }
}

/// Error returned when an event is invalid for the current runner state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RunnerError {
    /// Transition rejected by the runner lifecycle state machine.
    InvalidTransition {
        /// State before the rejected event.
        from: RunnerState,
        /// Rejected event tag.
        event_tag: u8,
    },
    /// Attempted to discard a runner while cleanup has not verified completion.
    CleanupPending,
}

/// Pure scalar transition function matching the Verus and Kani proofs.
///
/// Returns `u8::MAX` on invalid transitions. Guarantees:
/// - `STATE_TORN_DOWN` is absorbing (no event ever resurrects a torn-down VM).
/// - `EVENT_CANCEL` during `STATE_CANCELLING` or `STATE_CLEANING_UP` stays in
///   cleanup rather than skipping teardown.
/// - `EVENT_CLEANUP_FAILED` stays in `STATE_CLEANING_UP` (never `TornDown`).
#[must_use]
pub const fn next_runner_state(state: u8, event: u8) -> u8 {
    match (state, event) {
        (STATE_IDLE, EVENT_PROVISION) => STATE_PROVISIONING,
        (STATE_PROVISIONING, EVENT_BOOTED) => STATE_RUNNING,
        (STATE_PROVISIONING | STATE_RUNNING, EVENT_CANCEL) => STATE_CANCELLING,
        (STATE_CANCELLING, EVENT_CANCEL) => STATE_CANCELLING,
        (STATE_CLEANING_UP, EVENT_CANCEL) => STATE_CLEANING_UP,
        (STATE_RUNNING | STATE_CANCELLING, EVENT_JOB_EXITED) => STATE_CLEANING_UP,
        (STATE_CANCELLING | STATE_CLEANING_UP, EVENT_CLEANUP_COMPLETED) => STATE_TORN_DOWN,
        (STATE_CANCELLING | STATE_CLEANING_UP, EVENT_CLEANUP_FAILED) => STATE_CLEANING_UP,
        (STATE_TORN_DOWN, EVENT_CANCEL) => STATE_TORN_DOWN,
        _ => u8::MAX,
    }
}

/// Ephemeral runner lifecycle tracker retaining ownership until teardown succeeds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerMachine {
    backend: RunnerBackend,
    state: RunnerState,
    cancelled: bool,
    resource_retained: bool,
    teardown_attempts: u32,
    job_exit_code: Option<i32>,
}

impl RunnerMachine {
    /// Creates a new idle runner state machine for `backend`.
    #[must_use]
    pub const fn new(backend: RunnerBackend) -> Self {
        Self {
            backend,
            state: RunnerState::Idle,
            cancelled: false,
            resource_retained: false,
            teardown_attempts: 0,
            job_exit_code: None,
        }
    }

    /// Returns the virtualization backend.
    #[must_use]
    pub const fn backend(&self) -> RunnerBackend {
        self.backend
    }

    /// Returns the current lifecycle state.
    #[must_use]
    pub const fn state(&self) -> RunnerState {
        self.state
    }

    /// Returns `true` if cancellation was ever observed.
    #[must_use]
    pub const fn is_cancelled(&self) -> bool {
        self.cancelled
    }

    /// Returns `true` while ephemeral guest/storage ownership is still held.
    #[must_use]
    pub const fn has_retained_resources(&self) -> bool {
        self.resource_retained
    }

    /// Number of teardown cleanup attempts recorded.
    #[must_use]
    pub const fn teardown_attempts(&self) -> u32 {
        self.teardown_attempts
    }

    /// Exit code reported by the guest job, if it exited.
    #[must_use]
    pub const fn job_exit_code(&self) -> Option<i32> {
        self.job_exit_code
    }

    /// Applies `event` strictly according to [`next_runner_state`].
    pub fn apply(&mut self, event: RunnerEvent) -> Result<RunnerState, RunnerError> {
        let next_tag = next_runner_state(self.state.as_u8(), event.as_u8());
        let Some(next) = RunnerState::from_u8(next_tag) else {
            return Err(RunnerError::InvalidTransition {
                from: self.state,
                event_tag: event.as_u8(),
            });
        };

        match event {
            RunnerEvent::Provision => {
                self.resource_retained = true;
            }
            RunnerEvent::Cancel => {
                self.cancelled = true;
            }
            RunnerEvent::JobExited { exit_code } => {
                self.job_exit_code = Some(exit_code);
            }
            RunnerEvent::CleanupCompleted => {
                self.teardown_attempts = self.teardown_attempts.saturating_add(1);
                self.resource_retained = false;
            }
            RunnerEvent::CleanupFailed => {
                self.teardown_attempts = self.teardown_attempts.saturating_add(1);
                self.resource_retained = true;
            }
            RunnerEvent::Booted => {}
        }
        self.state = next;
        Ok(self.state)
    }

    /// Checks whether the runner handle may be safely released.
    pub const fn verify_released(&self) -> Result<(), RunnerError> {
        if matches!(self.state, RunnerState::Idle | RunnerState::TornDown)
            && !self.resource_retained
        {
            Ok(())
        } else {
            Err(RunnerError::CleanupPending)
        }
    }
}

/// Packs `(state_tag, cancelled, epoch)` into a single 64-bit word.
///
/// Layout:
/// - bits `0..8`: `state_tag`
/// - bit `8`: `cancelled` flag
/// - bits `32..64`: monotonic `epoch`
#[must_use]
pub const fn pack_runner_fence(state_tag: u8, cancelled: bool, epoch: u32) -> u64 {
    let cancel_bit = if cancelled { 1u64 << 8 } else { 0u64 };
    ((epoch as u64) << 32) | cancel_bit | (state_tag as u64)
}

/// Unpacks a word created by [`pack_runner_fence`].
#[must_use]
pub const fn unpack_runner_fence(packed: u64) -> (u8, bool, u32) {
    #[allow(clippy::cast_possible_truncation)]
    let state_tag = (packed & 0xff) as u8;
    let cancelled = ((packed >> 8) & 1) != 0;
    #[allow(clippy::cast_possible_truncation)]
    let epoch = (packed >> 32) as u32;
    (state_tag, cancelled, epoch)
}

/// Lock-free single-word coordination fence for concurrent cancel/cleanup/teardown.
pub struct AtomicRunnerFence {
    word: AtomicU64,
}

impl AtomicRunnerFence {
    /// Creates a fence initialized to `STATE_IDLE`, uncancelled, epoch `0`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(pack_runner_fence(STATE_IDLE, false, 0)),
        }
    }

    /// Creates a fence initialized to `STATE_IDLE`, uncancelled, epoch `0`.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(pack_runner_fence(STATE_IDLE, false, 0)),
        }
    }

    /// Loads the current `(state_tag, cancelled, epoch)` snapshot with `Acquire`.
    #[must_use]
    pub fn load(&self) -> (u8, bool, u32) {
        unpack_runner_fence(self.word.load(Ordering::Acquire))
    }

    /// Attempts to apply `event` atomically, preserving absorbing `cancelled`
    /// and `STATE_TORN_DOWN` semantics and advancing `epoch` monotonically.
    pub fn transition(&self, event: u8) -> Result<(u8, bool, u32), RunnerError> {
        loop {
            let cur = self.word.load(Ordering::Acquire);
            let (state, cancelled, epoch) = unpack_runner_fence(cur);
            let next_state = next_runner_state(state, event);
            let Some(next_typed) = RunnerState::from_u8(next_state) else {
                let from = RunnerState::from_u8(state).unwrap_or(RunnerState::Idle);
                return Err(RunnerError::InvalidTransition {
                    from,
                    event_tag: event,
                });
            };
            let next_cancelled = cancelled || event == EVENT_CANCEL;
            let next_epoch = epoch.saturating_add(1);
            let next_word = pack_runner_fence(next_typed.as_u8(), next_cancelled, next_epoch);
            if self
                .word
                .compare_exchange_weak(cur, next_word, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok((next_typed.as_u8(), next_cancelled, next_epoch));
            }
        }
    }
}

impl Default for AtomicRunnerFence {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn cancellation_during_cleanup_and_retry_guarantee_teardown() {
        let mut r = RunnerMachine::new(RunnerBackend::FirecrackerKvm);
        assert!(r.verify_released().is_ok());

        r.apply(RunnerEvent::Provision).expect("provision");
        assert!(r.has_retained_resources());
        assert_eq!(r.verify_released(), Err(RunnerError::CleanupPending));

        r.apply(RunnerEvent::Booted).expect("booted");
        r.apply(RunnerEvent::Cancel).expect("cancel");
        assert!(r.is_cancelled());
        assert_eq!(r.state(), RunnerState::Cancelling);

        r.apply(RunnerEvent::JobExited { exit_code: 130 })
            .expect("exit");
        assert_eq!(r.state(), RunnerState::CleaningUp);

        // Cancel arriving during cleanup is idempotent and does not skip teardown.
        r.apply(RunnerEvent::Cancel).expect("cancel in cleanup");
        assert_eq!(r.state(), RunnerState::CleaningUp);
        assert!(r.has_retained_resources());

        // Failed cleanup retains ownership and stays in CleaningUp.
        r.apply(RunnerEvent::CleanupFailed).expect("cleanup failed");
        assert_eq!(r.state(), RunnerState::CleaningUp);
        assert!(r.has_retained_resources());
        assert_eq!(r.teardown_attempts(), 1);
        assert_eq!(r.verify_released(), Err(RunnerError::CleanupPending));

        // Successful retry transitions to absorbing TornDown and releases ownership.
        r.apply(RunnerEvent::CleanupCompleted)
            .expect("cleanup completed");
        assert_eq!(r.state(), RunnerState::TornDown);
        assert!(!r.has_retained_resources());
        assert_eq!(r.teardown_attempts(), 2);
        assert!(r.verify_released().is_ok());

        // TornDown cannot resurrect.
        assert!(r.apply(RunnerEvent::Provision).is_err());
        assert_eq!(r.state(), RunnerState::TornDown);
        assert!(r.is_cancelled());
    }

    #[test]
    fn fence_pack_unpack_roundtrip() {
        let word = pack_runner_fence(STATE_CLEANING_UP, true, 42);
        assert_eq!(unpack_runner_fence(word), (STATE_CLEANING_UP, true, 42));
    }
}
