//! Lock-free absorbing audit completion latch for `elynix-typed-audit`.
//!
//! Packs `(passed_count, epoch, faulted)` into a single `AtomicU64`:
//! - bits `0..=31`: passing check count (saturating)
//! - bits `32..=62`: monotonic audit epoch (saturating)
//! - bit `63`: permanently absorbing fault indicator

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Mask covering the 32-bit pass counter.
pub const AUDIT_COUNT_MASK: u64 = 0xFFFF_FFFF;
/// Bit shift of the 31-bit monotonic epoch field.
pub const AUDIT_EPOCH_SHIFT: u32 = 32;
/// Mask covering the 31-bit epoch field after shifting right.
pub const AUDIT_EPOCH_MASK: u64 = 0x7FFF_FFFF;
/// Permanently absorbing fault bit (bit 63).
pub const AUDIT_FAULT_BIT: u64 = 1u64 << 63;

/// Packs `(count, epoch, faulted)` into a single `u64` word.
#[must_use]
pub const fn pack_audit_latch(count: u32, epoch: u32, faulted: bool) -> u64 {
    let f = if faulted { AUDIT_FAULT_BIT } else { 0 };
    f | (((epoch as u64) & AUDIT_EPOCH_MASK) << AUDIT_EPOCH_SHIFT) | (count as u64)
}

/// Unpacks `(count, epoch, faulted)` from a single `u64` word.
#[must_use]
pub const fn unpack_audit_latch(word: u64) -> (u32, u32, bool) {
    let count = (word & AUDIT_COUNT_MASK) as u32;
    let epoch = ((word >> AUDIT_EPOCH_SHIFT) & AUDIT_EPOCH_MASK) as u32;
    let faulted = (word & AUDIT_FAULT_BIT) != 0;
    (count, epoch, faulted)
}

/// Lock-free audit progress latch whose fault bit can never be cleared.
pub struct AtomicAuditLatch {
    word: AtomicU64,
}

impl AtomicAuditLatch {
    /// Creates a zeroed latch (`count = 0, epoch = 0, faulted = false`).
    #[cfg(not(loom))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates a zeroed latch (`count = 0, epoch = 0, faulted = false`).
    #[cfg(loom)]
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Records one completed audit check, saturating `count` and `epoch`.
    pub fn record_pass(&self) -> (u32, u32, bool) {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (count, epoch, faulted) = unpack_audit_latch(cur);
            let next = pack_audit_latch(
                count.saturating_add(1),
                epoch.saturating_add(1).min(AUDIT_EPOCH_MASK as u32),
                faulted,
            );
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return unpack_audit_latch(next),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Permanently latches the fault bit.
    pub fn latch_fault(&self) {
        self.word.fetch_or(AUDIT_FAULT_BIT, Ordering::AcqRel);
    }

    /// Returns the current unpacked `(count, epoch, faulted)` snapshot.
    #[must_use]
    pub fn snapshot(&self) -> (u32, u32, bool) {
        unpack_audit_latch(self.word.load(Ordering::Acquire))
    }
}

impl Default for AtomicAuditLatch {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_audit_latch_fault_absorbing_and_count_exact() {
        loom::model(|| {
            let latch = Arc::new(AtomicAuditLatch::new());
            let l1 = Arc::clone(&latch);
            let l2 = Arc::clone(&latch);
            let t1 = thread::spawn(move || {
                l1.record_pass();
                l1.latch_fault();
            });
            let t2 = thread::spawn(move || {
                l2.record_pass();
            });
            t1.join().unwrap();
            t2.join().unwrap();
            let (count, epoch, faulted) = latch.snapshot();
            assert_eq!(count, 2);
            assert_eq!(epoch, 2);
            assert!(faulted);
        });
    }
}
