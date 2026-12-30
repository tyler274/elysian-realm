//! Lock-free single-word snapshot/fault/rollback latch with absorbing seal bit.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::OracleError;

/// Maximum representable non-zero snapshot ID stored in the 32-bit latch lane.
pub const MAX_LATCH_SNAPSHOT_ID: u32 = 0xffff_ffff;

const PHASE_MASK: u64 = 0x7;
const SNAPSHOT_SHIFT: u32 = 8;
const SNAPSHOT_MASK: u64 = 0xffff_ffff;
const FAULT_BIT: u64 = 1u64 << 62;
const SEAL_BIT: u64 = 1u64 << 63;

/// Phase stored in the low 3 bits of [`SnapshotRollbackLatch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum LatchPhase {
    /// No snapshot recorded yet.
    Idle = 0,
    /// Pre-deploy snapshot pinned.
    Snapshotted = 1,
    /// Candidate deployment applied.
    Deployed = 2,
    /// Health checks passed and deployment committed (forbidden once faulted).
    Committed = 3,
    /// Fault observed; rollback in progress.
    RollingBack = 4,
    /// Rollback finished to the exact pinned snapshot ID.
    RolledBack = 5,
}

impl LatchPhase {
    /// Converts a compact 3-bit tag to [`LatchPhase`].
    #[must_use]
    pub const fn from_u8(tag: u8) -> Self {
        match tag {
            1 => Self::Snapshotted,
            2 => Self::Deployed,
            3 => Self::Committed,
            4 => Self::RollingBack,
            5 => Self::RolledBack,
            _ => Self::Idle,
        }
    }

    /// Returns the compact 3-bit tag.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Unpacked snapshot of [`SnapshotRollbackLatch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LatchSnapshot {
    /// Current lifecycle phase.
    pub phase: LatchPhase,
    /// Pinned non-zero pre-deploy snapshot ID (`0` before snapshotting).
    pub snapshot_id: u32,
    /// `true` once a fault has been injected.
    pub fault_injected: bool,
    /// `true` once the latch has been permanently sealed.
    pub sealed: bool,
}

/// Packs `(phase, snapshot_id, fault_injected, sealed)` into a single 64-bit word.
#[must_use]
pub const fn pack_latch(
    phase: LatchPhase,
    snapshot_id: u32,
    fault_injected: bool,
    sealed: bool,
) -> u64 {
    let fault = if fault_injected { FAULT_BIT } else { 0 };
    let seal = if sealed { SEAL_BIT } else { 0 };
    seal | fault | ((snapshot_id as u64) << SNAPSHOT_SHIFT) | ((phase.as_u8() as u64) & PHASE_MASK)
}

/// Unpacks a 64-bit latch word into a [`LatchSnapshot`].
#[must_use]
pub const fn unpack_latch(raw: u64) -> LatchSnapshot {
    LatchSnapshot {
        phase: LatchPhase::from_u8((raw & PHASE_MASK) as u8),
        snapshot_id: ((raw >> SNAPSHOT_SHIFT) & SNAPSHOT_MASK) as u32,
        fault_injected: (raw & FAULT_BIT) != 0,
        sealed: (raw & SEAL_BIT) != 0,
    }
}

/// Thread-safe single-`AtomicU64` latch coordinating concurrent snapshot,
/// fault-injection, commit, rollback, and absorbing seal transitions.
pub struct SnapshotRollbackLatch {
    state: AtomicU64,
}

impl Default for SnapshotRollbackLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl SnapshotRollbackLatch {
    /// Creates an idle, unsealed latch with no pinned snapshot.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Creates an idle, unsealed latch (Loom constructor).
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Loads the current consistent snapshot.
    #[must_use]
    pub fn snapshot(&self) -> LatchSnapshot {
        unpack_latch(self.state.load(Ordering::Acquire))
    }

    /// Pins a non-zero pre-deploy snapshot (`Idle -> Snapshotted`).
    pub fn record_snapshot(&self, snapshot_id: u32) -> Result<(), OracleError> {
        if snapshot_id == 0 {
            return Err(OracleError::InvalidLatchSnapshotId);
        }
        self.update(|cur| {
            if cur.sealed {
                return Err(OracleError::LatchSealed);
            }
            if cur.phase != LatchPhase::Idle {
                return Err(OracleError::InvalidLatchTransition);
            }
            Ok(pack_latch(
                LatchPhase::Snapshotted,
                snapshot_id,
                cur.fault_injected,
                false,
            ))
        })
    }

    /// Marks the candidate deployment applied (`Snapshotted -> Deployed`).
    pub fn mark_deployed(&self) -> Result<(), OracleError> {
        self.update(|cur| {
            if cur.sealed {
                return Err(OracleError::LatchSealed);
            }
            if cur.phase != LatchPhase::Snapshotted || cur.snapshot_id == 0 {
                return Err(OracleError::InvalidLatchTransition);
            }
            Ok(pack_latch(
                LatchPhase::Deployed,
                cur.snapshot_id,
                cur.fault_injected,
                false,
            ))
        })
    }

    /// Records a synthetic or observed fault, blocking any subsequent commit.
    pub fn inject_fault(&self) -> Result<(), OracleError> {
        self.update(|cur| {
            if cur.sealed {
                return Err(OracleError::LatchSealed);
            }
            let next_phase = match cur.phase {
                LatchPhase::Deployed => LatchPhase::RollingBack,
                LatchPhase::Committed => return Err(OracleError::InvalidLatchTransition),
                other => other,
            };
            Ok(pack_latch(next_phase, cur.snapshot_id, true, false))
        })
    }

    /// Attempts to commit (`Deployed -> Committed`). Fails closed if a fault is set.
    pub fn try_commit(&self) -> Result<(), OracleError> {
        self.update(|cur| {
            if cur.sealed {
                return Err(OracleError::LatchSealed);
            }
            if cur.fault_injected {
                return Err(OracleError::CommitBlockedByFault);
            }
            if cur.phase != LatchPhase::Deployed || cur.snapshot_id == 0 {
                return Err(OracleError::InvalidLatchTransition);
            }
            Ok(pack_latch(
                LatchPhase::Committed,
                cur.snapshot_id,
                false,
                false,
            ))
        })
    }

    /// Completes rollback to the exact pinned pre-deploy snapshot ID.
    pub fn complete_rollback(&self) -> Result<u32, OracleError> {
        let mut restored = 0u32;
        self.update(|cur| {
            if cur.sealed {
                return Err(OracleError::LatchSealed);
            }
            if cur.snapshot_id == 0
                || (!cur.fault_injected && cur.phase != LatchPhase::RollingBack)
                || cur.phase == LatchPhase::Committed
            {
                return Err(OracleError::InvalidLatchTransition);
            }
            restored = cur.snapshot_id;
            Ok(pack_latch(
                LatchPhase::RolledBack,
                cur.snapshot_id,
                true,
                false,
            ))
        })?;
        Ok(restored)
    }

    /// Permanently seals the latch; idempotent once sealed.
    pub fn seal(&self) -> LatchSnapshot {
        let mut current = self.state.load(Ordering::Acquire);
        loop {
            let snap = unpack_latch(current);
            if snap.sealed {
                return snap;
            }
            let next = current | SEAL_BIT;
            match self.state.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return unpack_latch(next),
                Err(actual) => current = actual,
            }
        }
    }

    fn update<F>(&self, mut transition: F) -> Result<(), OracleError>
    where
        F: FnMut(LatchSnapshot) -> Result<u64, OracleError>,
    {
        let mut current = self.state.load(Ordering::Acquire);
        loop {
            let next = transition(unpack_latch(current))?;
            match self.state.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(actual) => current = actual,
            }
        }
    }
}
