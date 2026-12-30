//! Lock-free single-word monotonic fail-closed audit violation latch.
//!
//! Word layout (`u64`):
//! - bits `32..64`: saturating violation count (`u32`)
//! - bit `0`: `TRIPPED` (monotonic, never clears once set)
//! - bit `1`: `SEALED_CLEAN` (only settable when `count == 0 && !TRIPPED`)

use crate::AuditError;

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};

const BIT_TRIPPED: u64 = 1 << 0;
const BIT_SEALED_CLEAN: u64 = 1 << 1;
const COUNT_SHIFT: u32 = 32;

/// Immutable point-in-time snapshot of [`AtomicAuditLatch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditSnapshot {
    /// Total recorded violations (saturating at `u32::MAX`).
    pub violations: u32,
    /// `true` once any violation has been recorded.
    pub tripped: bool,
    /// `true` if sealed clean before any violation occurred.
    pub sealed_clean: bool,
}

/// Lock-free fail-closed audit latch verified with Loom DPOR.
///
/// Invariant: `sealed_clean` and `tripped` (or `violations > 0`) are mutually
/// exclusive across all concurrent interleavings.
pub struct AtomicAuditLatch {
    state: AtomicU64,
}

impl Default for AtomicAuditLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicAuditLatch {
    /// Creates a new unsealed, untripped latch with zero violations.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Creates a new unsealed, untripped latch with zero violations (`loom`).
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Records a security violation atomically and trips the latch permanently.
    ///
    /// Returns [`AuditError::AlreadySealedClean`] if the audit was already
    /// sealed clean (preserving mutual exclusion).
    pub fn record_violation(&self) -> Result<u32, AuditError> {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & BIT_SEALED_CLEAN) != 0 {
                return Err(AuditError::AlreadySealedClean);
            }
            let count = (cur >> COUNT_SHIFT) as u32;
            let next_count = count.saturating_add(1);
            let next = (u64::from(next_count) << COUNT_SHIFT) | BIT_TRIPPED;
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_count),
                Err(observed) => cur = observed,
            }
        }
    }

    /// Seals the audit as clean iff zero violations have been recorded and the
    /// latch has not tripped.
    pub fn seal_clean(&self) -> Result<(), AuditError> {
        match self
            .state
            .compare_exchange(0, BIT_SEALED_CLEAN, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Ok(()),
            Err(observed) => {
                if (observed & BIT_SEALED_CLEAN) != 0 {
                    Ok(())
                } else {
                    Err(AuditError::AuditTripped)
                }
            }
        }
    }

    /// Reads a consistent atomic snapshot of the latch state.
    #[must_use]
    pub fn snapshot(&self) -> AuditSnapshot {
        let raw = self.state.load(Ordering::Acquire);
        AuditSnapshot {
            violations: (raw >> COUNT_SHIFT) as u32,
            tripped: (raw & BIT_TRIPPED) != 0,
            sealed_clean: (raw & BIT_SEALED_CLEAN) != 0,
        }
    }
}
