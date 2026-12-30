//! Lock-free single-word monotonic benchmark result ledger with absorbing
//! `sealed` bit.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Bit width reserved for each pass/fail counter inside [`AtomicBenchLedger`].
pub const LEDGER_COUNTER_BITS: u32 = 31;
/// Maximum representable counter value inside [`AtomicBenchLedger`].
pub const LEDGER_COUNTER_MAX: u64 = (1u64 << LEDGER_COUNTER_BITS) - 1;
/// Bit position of the absorbing `sealed` latch bit.
pub const LEDGER_SEALED_SHIFT: u32 = 62;
const LEDGER_SEALED_BIT: u64 = 1u64 << LEDGER_SEALED_SHIFT;
const LEDGER_FAIL_SHIFT: u32 = LEDGER_COUNTER_BITS;

/// Consistent snapshot decoded from one atomic load of [`AtomicBenchLedger`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LedgerSnapshot {
    /// Recorded passing benchmark checks.
    pub passed: u64,
    /// Recorded failing benchmark checks.
    pub failed: u64,
    /// True once [`AtomicBenchLedger::seal`] has latched permanently.
    pub sealed: bool,
}

impl LedgerSnapshot {
    /// Total recorded benchmark checks (`passed + failed`).
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.passed + self.failed
    }

    const fn decode(raw: u64) -> Self {
        Self {
            passed: raw & LEDGER_COUNTER_MAX,
            failed: (raw >> LEDGER_FAIL_SHIFT) & LEDGER_COUNTER_MAX,
            sealed: (raw & LEDGER_SEALED_BIT) != 0,
        }
    }
}

/// Lock-free single-word ledger tracking benchmark pass/fail counts before
/// sealing the report for JSON emission.
pub struct AtomicBenchLedger {
    packed: AtomicU64,
}

impl Default for AtomicBenchLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicBenchLedger {
    /// Creates an empty, unsealed benchmark ledger.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            packed: AtomicU64::new(0),
        }
    }

    /// Creates an empty, unsealed benchmark ledger under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            packed: AtomicU64::new(0),
        }
    }

    /// Records one passing check if not yet sealed and below counter capacity.
    #[must_use]
    pub fn record_pass(&self) -> bool {
        self.bump(0)
    }

    /// Records one failing check if not yet sealed and below counter capacity.
    #[must_use]
    pub fn record_fail(&self) -> bool {
        self.bump(LEDGER_FAIL_SHIFT)
    }

    /// Permanently seals the ledger and returns the frozen snapshot.
    #[must_use]
    pub fn seal(&self) -> LedgerSnapshot {
        let prev = self.packed.fetch_or(LEDGER_SEALED_BIT, Ordering::AcqRel);
        LedgerSnapshot::decode(prev | LEDGER_SEALED_BIT)
    }

    /// Loads a consistent snapshot without modifying state.
    #[must_use]
    pub fn snapshot(&self) -> LedgerSnapshot {
        LedgerSnapshot::decode(self.packed.load(Ordering::Acquire))
    }

    fn bump(&self, shift: u32) -> bool {
        let mut cur = self.packed.load(Ordering::Acquire);
        loop {
            if (cur & LEDGER_SEALED_BIT) != 0 {
                return false;
            }
            if ((cur >> shift) & LEDGER_COUNTER_MAX) >= LEDGER_COUNTER_MAX {
                return false;
            }
            let next = cur + (1u64 << shift);
            match self
                .packed
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }
}
