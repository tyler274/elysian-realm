//! Lock-free concurrent security audit ledger verified with Loom DPOR.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Snapshot of [`AtomicPnrAuditLedger`] counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LedgerSnapshot {
    /// Total checks recorded.
    pub total: u64,
    /// Checks allowed.
    pub allowed: u64,
    /// Checks denied.
    pub denied: u64,
}

/// Lock-free audit counter set using `Release` + `AcqRel` publication chaining.
pub struct AtomicPnrAuditLedger {
    total: AtomicU64,
    allowed: AtomicU64,
    denied: AtomicU64,
}

impl AtomicPnrAuditLedger {
    /// Creates a zero-initialized ledger.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            total: AtomicU64::new(0),
            allowed: AtomicU64::new(0),
            denied: AtomicU64::new(0),
        }
    }

    /// Creates a zero-initialized ledger under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            total: AtomicU64::new(0),
            allowed: AtomicU64::new(0),
            denied: AtomicU64::new(0),
        }
    }

    /// Records a single audit decision without losing concurrent updates.
    pub fn record(&self, is_allowed: bool) {
        if is_allowed {
            self.allowed.fetch_add(1, Ordering::Release);
        } else {
            self.denied.fetch_add(1, Ordering::Release);
        }
        self.total.fetch_add(1, Ordering::AcqRel);
    }

    /// Reads total, allowed, and denied counters.
    #[must_use]
    pub fn snapshot(&self) -> LedgerSnapshot {
        let total = self.total.load(Ordering::Acquire);
        let allowed = self.allowed.load(Ordering::Acquire);
        let denied = self.denied.load(Ordering::Acquire);
        LedgerSnapshot {
            total,
            allowed,
            denied,
        }
    }
}

impl Default for AtomicPnrAuditLedger {
    fn default() -> Self {
        Self::new()
    }
}
