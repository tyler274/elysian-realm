//! Lock-free single-word packed `AtomicU64` ONNX Runtime conformance run ledger.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use elysian_cuda_ecosystem::SuiteStatus;

/// Bit width of each counter lane inside the packed `AtomicU64` word.
pub const ORT_LEDGER_BITS: u64 = 15;

/// Maximum counter value representable in one 15-bit lane (`(1 << 15) - 1`).
pub const ORT_LEDGER_MAX: u64 = 32767;

/// Bit position of the absorbing finalize latch inside the packed word.
pub const ORT_LEDGER_FINALIZED_SHIFT: u64 = 63;

const LANE_MASK: u64 = ORT_LEDGER_MAX;
const FINALIZED_BIT: u64 = 1u64 << ORT_LEDGER_FINALIZED_SHIFT;

/// Immutable snapshot of [`OrtRunLedger`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OrtLedgerSnapshot {
    /// Count of passing operator suites.
    pub pass: u64,
    /// Count of expected-failure suites.
    pub xfail: u64,
    /// Count of unexpected-failure suites.
    pub fail: u64,
    /// Count of skipped suites.
    pub skipped: u64,
    /// True once `finalize()` has latched the ledger.
    pub finalized: bool,
}

impl OrtLedgerSnapshot {
    /// Total accepted outcomes across all four status lanes.
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.pass + self.xfail + self.fail + self.skipped
    }
}

/// Maps a [`SuiteStatus`] to its bit offset inside the packed state word.
#[must_use]
pub const fn ort_lane_shift(status: SuiteStatus) -> u64 {
    match status {
        SuiteStatus::Pass => 0,
        SuiteStatus::Xfail => ORT_LEDGER_BITS,
        SuiteStatus::Fail => ORT_LEDGER_BITS * 2,
        SuiteStatus::Skipped => ORT_LEDGER_BITS * 3,
    }
}

/// Packs four 15-bit counters and the finalized flag into one `u64` word.
#[must_use]
pub const fn pack_ort_ledger(
    pass: u64,
    xfail: u64,
    fail: u64,
    skipped: u64,
    finalized: bool,
) -> u64 {
    let word = (pass & LANE_MASK)
        | ((xfail & LANE_MASK) << ORT_LEDGER_BITS)
        | ((fail & LANE_MASK) << (ORT_LEDGER_BITS * 2))
        | ((skipped & LANE_MASK) << (ORT_LEDGER_BITS * 3));
    if finalized {
        word | FINALIZED_BIT
    } else {
        word
    }
}

/// Unpacks a raw `u64` word into an [`OrtLedgerSnapshot`].
#[must_use]
pub const fn unpack_ort_ledger(raw: u64) -> OrtLedgerSnapshot {
    OrtLedgerSnapshot {
        pass: raw & LANE_MASK,
        xfail: (raw >> ORT_LEDGER_BITS) & LANE_MASK,
        fail: (raw >> (ORT_LEDGER_BITS * 2)) & LANE_MASK,
        skipped: (raw >> (ORT_LEDGER_BITS * 3)) & LANE_MASK,
        finalized: (raw & FINALIZED_BIT) != 0,
    }
}

/// Pure single-step transition for recording one status into a packed ledger word.
#[must_use]
pub const fn ort_ledger_step(raw: u64, status: SuiteStatus) -> Option<u64> {
    if (raw & FINALIZED_BIT) != 0 {
        return None;
    }
    let shift = ort_lane_shift(status);
    let cur = (raw >> shift) & LANE_MASK;
    if cur >= ORT_LEDGER_MAX {
        return None;
    }
    Some(raw + (1u64 << shift))
}

/// Lock-free single-word ORT conformance run ledger with an absorbing finalize latch.
#[derive(Debug)]
pub struct OrtRunLedger {
    state: AtomicU64,
}

impl Default for OrtRunLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl OrtRunLedger {
    /// Creates an empty, unfinalized ledger.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Creates an empty, unfinalized ledger (non-`const` under Loom).
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Records one operator suite status, returning `false` after finalization or saturation.
    pub fn record(&self, status: SuiteStatus) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let Some(next) = ort_ledger_step(cur, status) else {
                return false;
            };
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Latches the ledger into the finalized state and returns the frozen snapshot.
    pub fn finalize(&self) -> OrtLedgerSnapshot {
        let prev = self.state.fetch_or(FINALIZED_BIT, Ordering::AcqRel);
        unpack_ort_ledger(prev | FINALIZED_BIT)
    }

    /// Returns a consistent point-in-time snapshot.
    #[must_use]
    pub fn snapshot(&self) -> OrtLedgerSnapshot {
        unpack_ort_ledger(self.state.load(Ordering::Acquire))
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn pack_step_and_finalize_roundtrip() {
        let packed = pack_ort_ledger(8, 1, 0, 1, false);
        let snap = unpack_ort_ledger(packed);
        assert_eq!(snap.pass, 8);
        assert_eq!(snap.xfail, 1);
        assert_eq!(snap.fail, 0);
        assert_eq!(snap.skipped, 1);
        assert_eq!(snap.total(), 10);
        assert!(!snap.finalized);

        let next = ort_ledger_step(packed, SuiteStatus::Pass).unwrap();
        assert_eq!(unpack_ort_ledger(next).pass, 9);

        let ledger = OrtRunLedger::new();
        assert!(ledger.record(SuiteStatus::Pass));
        let frozen = ledger.finalize();
        assert!(frozen.finalized);
        assert!(!ledger.record(SuiteStatus::Pass));
        assert_eq!(ledger.snapshot(), frozen);
    }
}
