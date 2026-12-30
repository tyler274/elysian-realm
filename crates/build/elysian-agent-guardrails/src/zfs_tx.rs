//! Transactional ZFS `(re)deploy` snapshot, health-check, and rollback FSM.

use crate::GuardrailError;

/// Error returned on invalid transactional state transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZfsTxError {
    /// Expected the machine to be in `Idle`.
    NotIdle,
    /// Snapshot ID must be non-zero.
    InvalidSnapshotId,
    /// Cannot apply changes before a pre-deploy snapshot is taken.
    MissingSnapshot,
    /// Cannot enter health checking before changes are applied.
    NotApplied,
    /// Health check did not pass; commit is forbidden.
    HealthCheckFailed,
    /// Rollback requires a live pre-deploy snapshot.
    RollbackUnavailable,
    /// Transition is illegal from the current terminal state.
    TerminalState,
}

/// Phase of a transactional ZFS `(re)deploy` operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeployPhase {
    /// No active deployment.
    Idle,
    /// Pre-deploy snapshot captured and pinned.
    Snapshotted,
    /// Candidate configuration/artifacts applied on top of snapshot.
    Applied,
    /// Post-apply health probes executing.
    HealthChecking,
    /// Health probes succeeded; transaction committed.
    Committed,
    /// Health check failed or aborted; rolling back to pre-deploy snapshot.
    RollingBack,
    /// Pre-deploy snapshot restored.
    RolledBack,
}

/// Pure-safe transactional ZFS `(re)deploy` state machine.
///
/// Enforces:
/// 1. `apply` requires a non-zero pre-deploy snapshot (`Snapshotted`).
/// 2. `commit` is reachable ONLY after `health_check(true)`.
/// 3. `health_check(false)` unconditionally transitions to `RollingBack`.
/// 4. `complete_rollback` returns the exact pinned `pre_snapshot_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZfsTxMachine {
    phase: DeployPhase,
    pre_snapshot_id: u64,
    restored_snapshot_id: Option<u64>,
}

impl Default for ZfsTxMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl ZfsTxMachine {
    /// Creates an idle transaction state machine.
    pub const fn new() -> Self {
        Self {
            phase: DeployPhase::Idle,
            pre_snapshot_id: 0,
            restored_snapshot_id: None,
        }
    }

    /// Returns the current phase.
    pub const fn phase(&self) -> DeployPhase {
        self.phase
    }

    /// Returns the pinned pre-deploy snapshot ID (`0` if none).
    pub const fn pre_snapshot_id(&self) -> u64 {
        self.pre_snapshot_id
    }

    /// Returns the snapshot ID restored by rollback, if completed.
    pub const fn restored_snapshot_id(&self) -> Option<u64> {
        self.restored_snapshot_id
    }

    /// Captures a non-zero pre-deploy snapshot (`Idle -> Snapshotted`).
    pub fn snapshot(&mut self, snapshot_id: u64) -> Result<(), GuardrailError> {
        if self.phase != DeployPhase::Idle {
            return Err(GuardrailError::InvalidTxTransition(ZfsTxError::NotIdle));
        }
        if snapshot_id == 0 {
            return Err(GuardrailError::InvalidTxTransition(
                ZfsTxError::InvalidSnapshotId,
            ));
        }
        self.pre_snapshot_id = snapshot_id;
        self.restored_snapshot_id = None;
        self.phase = DeployPhase::Snapshotted;
        Ok(())
    }

    /// Applies the candidate deployment (`Snapshotted -> Applied`).
    pub fn apply(&mut self) -> Result<(), GuardrailError> {
        if self.phase != DeployPhase::Snapshotted || self.pre_snapshot_id == 0 {
            return Err(GuardrailError::InvalidTxTransition(
                ZfsTxError::MissingSnapshot,
            ));
        }
        self.phase = DeployPhase::Applied;
        Ok(())
    }

    /// Starts post-apply health checks (`Applied -> HealthChecking`).
    pub fn begin_health_check(&mut self) -> Result<(), GuardrailError> {
        if self.phase != DeployPhase::Applied {
            return Err(GuardrailError::InvalidTxTransition(ZfsTxError::NotApplied));
        }
        self.phase = DeployPhase::HealthChecking;
        Ok(())
    }

    /// Records the health-check outcome.
    ///
    /// On `passed == true`, commits (`HealthChecking -> Committed`).
    /// On `passed == false`, forces rollback (`HealthChecking -> RollingBack`).
    pub fn finish_health_check(&mut self, passed: bool) -> Result<DeployPhase, GuardrailError> {
        if self.phase != DeployPhase::HealthChecking {
            return Err(GuardrailError::InvalidTxTransition(
                ZfsTxError::HealthCheckFailed,
            ));
        }
        if passed {
            self.phase = DeployPhase::Committed;
        } else {
            self.phase = DeployPhase::RollingBack;
        }
        Ok(self.phase)
    }

    /// Completes rollback to the exact pre-deploy snapshot (`RollingBack -> RolledBack`).
    pub fn complete_rollback(&mut self) -> Result<u64, GuardrailError> {
        if self.phase != DeployPhase::RollingBack || self.pre_snapshot_id == 0 {
            return Err(GuardrailError::InvalidTxTransition(
                ZfsTxError::RollbackUnavailable,
            ));
        }
        self.phase = DeployPhase::RolledBack;
        self.restored_snapshot_id = Some(self.pre_snapshot_id);
        Ok(self.pre_snapshot_id)
    }

    /// Resets from a terminal state (`Committed` or `RolledBack`) back to `Idle`.
    pub fn reset(&mut self) -> Result<(), GuardrailError> {
        match self.phase {
            DeployPhase::Committed | DeployPhase::RolledBack => {
                *self = Self::new();
                Ok(())
            }
            _ => Err(GuardrailError::InvalidTxTransition(
                ZfsTxError::TerminalState,
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zfs_tx_commit_and_forced_rollback_paths() {
        let mut tx = ZfsTxMachine::new();
        assert_eq!(
            tx.apply(),
            Err(GuardrailError::InvalidTxTransition(
                ZfsTxError::MissingSnapshot
            ))
        );
        assert_eq!(
            tx.snapshot(0),
            Err(GuardrailError::InvalidTxTransition(
                ZfsTxError::InvalidSnapshotId
            ))
        );

        // Happy commit path.
        assert_eq!(tx.snapshot(77), Ok(()));
        assert_eq!(tx.apply(), Ok(()));
        assert_eq!(tx.begin_health_check(), Ok(()));
        assert_eq!(tx.finish_health_check(true), Ok(DeployPhase::Committed));
        assert_eq!(tx.reset(), Ok(()));

        // Failed health-check forces rollback to exact snapshot ID.
        assert_eq!(tx.snapshot(88), Ok(()));
        assert_eq!(tx.apply(), Ok(()));
        assert_eq!(tx.begin_health_check(), Ok(()));
        assert_eq!(tx.finish_health_check(false), Ok(DeployPhase::RollingBack));
        assert_eq!(tx.complete_rollback(), Ok(88));
        assert_eq!(tx.restored_snapshot_id(), Some(88));
        assert_eq!(tx.reset(), Ok(()));
    }
}
