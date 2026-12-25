//! Lock-free multi-counter suite run ledger with an absorbing finalize latch.
//!
//! All four status counters (`pass`, `xfail`, `fail`, `skipped`) and the
//! absorbing `finalized` flag live inside one packed `AtomicU64` word so
//! `record()` and `finalize()` are strictly linearizable: once `finalize()`
//! returns a snapshot, no subsequent `record()` can succeed and every snapshot
//! observed afterward is identical.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::registry::SuiteStatus;

/// Bit width of each counter lane inside the packed `AtomicU64` state word.
pub const LEDGER_COUNTER_BITS: u64 = 15;

/// Maximum value representable in a single 15-bit counter lane (`(1 << 15) - 1`).
pub const LEDGER_COUNTER_MAX: u64 = 32767;

/// Bit position of the absorbing finalize latch inside the packed state word.
pub const LEDGER_FINALIZED_SHIFT: u64 = 63;

const LANE_MASK: u64 = LEDGER_COUNTER_MAX;
const FINALIZED_BIT: u64 = 1u64 << LEDGER_FINALIZED_SHIFT;

/// Unpacked immutable snapshot of a [`SuiteRunLedger`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LedgerSnapshot {
    /// Count of accepted `Pass` records.
    pub pass: u64,
    /// Count of accepted `Xfail` records.
    pub xfail: u64,
    /// Count of accepted `Fail` records.
    pub fail: u64,
    /// Count of accepted `Skipped` records.
    pub skipped: u64,
    /// True once `finalize()` has latched the ledger.
    pub finalized: bool,
}

impl LedgerSnapshot {
    /// Total count of accepted records across all four status lanes.
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.pass + self.xfail + self.fail + self.skipped
    }
}

/// Returns the bit offset of the lane corresponding to `status`.
#[must_use]
pub const fn status_lane_shift(status: SuiteStatus) -> u64 {
    match status {
        SuiteStatus::Pass => 0,
        SuiteStatus::Xfail => LEDGER_COUNTER_BITS,
        SuiteStatus::Fail => LEDGER_COUNTER_BITS * 2,
        SuiteStatus::Skipped => LEDGER_COUNTER_BITS * 3,
    }
}

/// Packs four lane counters and the finalized flag into a `u64` state word.
#[must_use]
pub const fn pack_ledger_state(
    pass: u64,
    xfail: u64,
    fail: u64,
    skipped: u64,
    finalized: bool,
) -> u64 {
    let word = (pass & LANE_MASK)
        | ((xfail & LANE_MASK) << LEDGER_COUNTER_BITS)
        | ((fail & LANE_MASK) << (LEDGER_COUNTER_BITS * 2))
        | ((skipped & LANE_MASK) << (LEDGER_COUNTER_BITS * 3));
    if finalized {
        word | FINALIZED_BIT
    } else {
        word
    }
}

/// Unpacks a raw `u64` state word into a [`LedgerSnapshot`].
#[must_use]
pub const fn unpack_ledger_state(raw: u64) -> LedgerSnapshot {
    LedgerSnapshot {
        pass: raw & LANE_MASK,
        xfail: (raw >> LEDGER_COUNTER_BITS) & LANE_MASK,
        fail: (raw >> (LEDGER_COUNTER_BITS * 2)) & LANE_MASK,
        skipped: (raw >> (LEDGER_COUNTER_BITS * 3)) & LANE_MASK,
        finalized: (raw & FINALIZED_BIT) != 0,
    }
}

/// Pure single-step transition for recording one status into a packed state word.
///
/// Returns `None` if the word is already finalized or the target lane is saturated.
#[must_use]
pub const fn ledger_record_step(raw: u64, status: SuiteStatus) -> Option<u64> {
    if (raw & FINALIZED_BIT) != 0 {
        return None;
    }
    let shift = status_lane_shift(status);
    let current = (raw >> shift) & LANE_MASK;
    if current >= LEDGER_COUNTER_MAX {
        return None;
    }
    Some(raw + (1u64 << shift))
}

/// Lock-free atomic suite run ledger with an absorbing finalize latch.
#[derive(Debug)]
pub struct SuiteRunLedger {
    state: AtomicU64,
}

impl Default for SuiteRunLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl SuiteRunLedger {
    /// Creates an empty, unfinalized ledger.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Attempts to record a single suite result.
    ///
    /// Returns `true` if accepted before finalization and without lane overflow,
    /// or `false` if already finalized or saturated.
    pub fn record(&self, status: SuiteStatus) -> bool {
        let mut current = self.state.load(Ordering::Acquire);
        loop {
            let Some(next) = ledger_record_step(current, status) else {
                return false;
            };
            match self.state.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(observed) => current = observed,
            }
        }
    }

    /// Latches the ledger into the finalized state and returns the frozen snapshot.
    ///
    /// Calling `finalize()` multiple times is idempotent and always returns the
    /// exact same frozen counters.
    pub fn finalize(&self) -> LedgerSnapshot {
        let prev = self.state.fetch_or(FINALIZED_BIT, Ordering::AcqRel);
        unpack_ledger_state(prev | FINALIZED_BIT)
    }

    /// Returns a consistent point-in-time snapshot of all lanes and the latch bit.
    #[must_use]
    pub fn snapshot(&self) -> LedgerSnapshot {
        unpack_ledger_state(self.state.load(Ordering::Acquire))
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn pack_unpack_and_step_roundtrip() {
        let packed = pack_ledger_state(12, 3, 1, 7, false);
        let snap = unpack_ledger_state(packed);
        assert_eq!(snap.pass, 12);
        assert_eq!(snap.xfail, 3);
        assert_eq!(snap.fail, 1);
        assert_eq!(snap.skipped, 7);
        assert!(!snap.finalized);
        assert_eq!(snap.total(), 23);

        let next = ledger_record_step(packed, SuiteStatus::Xfail).unwrap();
        assert_eq!(unpack_ledger_state(next).xfail, 4);
        assert_eq!(unpack_ledger_state(next).pass, 12);

        let frozen = packed | FINALIZED_BIT;
        assert!(ledger_record_step(frozen, SuiteStatus::Pass).is_none());

        let full = pack_ledger_state(LEDGER_COUNTER_MAX, 0, 0, 0, false);
        assert!(ledger_record_step(full, SuiteStatus::Pass).is_none());
        assert!(ledger_record_step(full, SuiteStatus::Fail).is_some());
    }

    #[test]
    fn finalize_blocks_future_records() {
        let ledger = SuiteRunLedger::new();
        assert!(ledger.record(SuiteStatus::Pass));
        assert!(ledger.record(SuiteStatus::Xfail));
        let frozen = ledger.finalize();
        assert!(frozen.finalized);
        assert_eq!(frozen.pass, 1);
        assert_eq!(frozen.xfail, 1);
        assert!(!ledger.record(SuiteStatus::Pass));
        assert_eq!(ledger.finalize(), frozen);
        assert_eq!(ledger.snapshot(), frozen);
    }
}
