//! Lock-free single-word monotonic audit gate blocking M29 cutover whenever
//! any P0/P1 finding is open.
//!
//! Word layout (`u64`):
//! - bits `32..64`: saturating open P0/P1 finding count (`u32`)
//! - bit `0`: `BLOCKED` (monotonic, never clears once set)
//! - bit `1`: `CUTOVER_READY` (settable only when `count == 0 && !BLOCKED`)

use crate::ForgeAuditError;

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

const BIT_BLOCKED: u64 = 1 << 0;
const BIT_CUTOVER_READY: u64 = 1 << 1;
const COUNT_SHIFT: u32 = 32;

/// Atomic snapshot of [`AtomicForgeAuditGate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForgeGateSnapshot {
    /// Number of recorded P0/P1 findings (saturating at `u32::MAX`).
    pub p0_p1_findings: u32,
    /// `true` once any P0/P1 finding has blocked cutover.
    pub blocked: bool,
    /// `true` if sealed ready with zero open P0/P1 findings.
    pub cutover_ready: bool,
}

/// Lock-free fail-closed cutover gate verified with Loom DPOR.
pub struct AtomicForgeAuditGate {
    state: AtomicU64,
}

impl Default for AtomicForgeAuditGate {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicForgeAuditGate {
    /// Creates a new unsealed, unblocked audit gate.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Creates a new unsealed, unblocked audit gate under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Records a P0/P1 security finding and permanently blocks cutover.
    pub fn record_blocking_finding(&self) -> Result<u32, ForgeAuditError> {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & BIT_CUTOVER_READY) != 0 {
                return Err(ForgeAuditError::GateAlreadySealed);
            }
            let next_count = ((cur >> COUNT_SHIFT) as u32).saturating_add(1);
            let next = (u64::from(next_count) << COUNT_SHIFT) | BIT_BLOCKED;
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_count),
                Err(observed) => cur = observed,
            }
        }
    }

    /// Seals the gate as cutover-ready iff zero P0/P1 findings exist.
    pub fn seal_cutover_ready(&self) -> Result<(), ForgeAuditError> {
        match self
            .state
            .compare_exchange(0, BIT_CUTOVER_READY, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Ok(()),
            Err(observed) => {
                if (observed & BIT_CUTOVER_READY) != 0 {
                    Ok(())
                } else {
                    Err(ForgeAuditError::CutoverBlocked)
                }
            }
        }
    }

    /// Reads an atomic point-in-time snapshot of the gate state.
    #[must_use]
    pub fn snapshot(&self) -> ForgeGateSnapshot {
        let raw = self.state.load(Ordering::Acquire);
        ForgeGateSnapshot {
            p0_p1_findings: (raw >> COUNT_SHIFT) as u32,
            blocked: (raw & BIT_BLOCKED) != 0,
            cutover_ready: (raw & BIT_CUTOVER_READY) != 0,
        }
    }
}
