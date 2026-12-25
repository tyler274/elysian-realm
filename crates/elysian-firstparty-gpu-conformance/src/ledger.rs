//! Lock-free single-word conformance run ledger with absorbing seal latch.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::ConformanceError;
use crate::policy::WorkloadStatus;

/// Maximum representable count in either the 31-bit pass or fail counter.
pub const MAX_LEDGER_COUNT: u32 = (1u32 << 31) - 1;

const SEAL_BIT: u64 = 1u64 << 63;
const COUNT_MASK: u64 = 0x7fff_ffff;

/// Unpacked snapshot of [`AtomicRunLedger`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LedgerSnapshot {
    /// Number of passed workloads recorded.
    pub passed: u32,
    /// Number of failed workloads recorded.
    pub failed: u32,
    /// `true` once [`AtomicRunLedger::seal`] has been invoked.
    pub sealed: bool,
}

/// Packs `(passed, failed, sealed)` into a single 64-bit word.
#[must_use]
pub const fn pack_ledger(passed: u32, failed: u32, sealed: bool) -> u64 {
    let seal = if sealed { SEAL_BIT } else { 0 };
    seal | (((failed & MAX_LEDGER_COUNT) as u64) << 31) | ((passed & MAX_LEDGER_COUNT) as u64)
}

/// Unpacks a 64-bit ledger word into a [`LedgerSnapshot`].
#[must_use]
pub const fn unpack_ledger(raw: u64) -> LedgerSnapshot {
    LedgerSnapshot {
        passed: (raw & COUNT_MASK) as u32,
        failed: ((raw >> 31) & COUNT_MASK) as u32,
        sealed: (raw & SEAL_BIT) != 0,
    }
}

/// Thread-safe single-`AtomicU64` run ledger preventing torn count reads and
/// rejecting late writes after sealing.
pub struct AtomicRunLedger {
    state: AtomicU64,
}

impl Default for AtomicRunLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicRunLedger {
    /// Creates an open, empty run ledger.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Creates an open, empty run ledger.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Reads a consistent [`LedgerSnapshot`] (`Acquire`).
    #[must_use]
    pub fn snapshot(&self) -> LedgerSnapshot {
        unpack_ledger(self.state.load(Ordering::Acquire))
    }

    /// Records one [`WorkloadStatus`] atomically via a CAS loop.
    pub fn record(&self, status: WorkloadStatus) -> Result<LedgerSnapshot, ConformanceError> {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let snap = unpack_ledger(cur);
            if snap.sealed {
                return Err(ConformanceError::LedgerSealed);
            }
            let (next_p, next_f) = match status {
                WorkloadStatus::Pass => {
                    if snap.passed >= MAX_LEDGER_COUNT {
                        return Err(ConformanceError::LedgerOverflow);
                    }
                    (snap.passed + 1, snap.failed)
                }
                WorkloadStatus::Fail(_) => {
                    if snap.failed >= MAX_LEDGER_COUNT {
                        return Err(ConformanceError::LedgerOverflow);
                    }
                    (snap.passed, snap.failed + 1)
                }
            };
            let next = pack_ledger(next_p, next_f, false);
            match self
                .state
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(unpack_ledger(next)),
                Err(observed) => cur = observed,
            }
        }
    }

    /// Permanently seals the ledger (`AcqRel`), returning the final snapshot.
    pub fn seal(&self) -> LedgerSnapshot {
        let prev = self.state.fetch_or(SEAL_BIT, Ordering::AcqRel);
        unpack_ledger(prev | SEAL_BIT)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn ledger_records_and_seals_monotonically() {
        let ledger = AtomicRunLedger::new();
        assert_eq!(
            ledger.snapshot(),
            LedgerSnapshot {
                passed: 0,
                failed: 0,
                sealed: false
            }
        );
        let s1 = ledger.record(WorkloadStatus::Pass).unwrap();
        assert_eq!(s1.passed, 1);
        let s2 = ledger
            .record(WorkloadStatus::Fail(ConformanceError::LicenseBlocked))
            .unwrap();
        assert_eq!((s2.passed, s2.failed, s2.sealed), (1, 1, false));
        let final_snap = ledger.seal();
        assert_eq!(
            (final_snap.passed, final_snap.failed, final_snap.sealed),
            (1, 1, true)
        );
        assert_eq!(
            ledger.record(WorkloadStatus::Pass),
            Err(ConformanceError::LedgerSealed)
        );
    }
}
