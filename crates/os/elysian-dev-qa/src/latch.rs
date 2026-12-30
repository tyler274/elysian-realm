//! Atomic monotonic QA run latch with absorbing fault state (Loom-verified).

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Absorbing failure bit (MSB). Once set, neither advance nor complete can succeed.
pub const QA_FAULT_BIT: u64 = 0x8000_0000_0000_0000;
/// Terminal healthy completion bit (bit 62). Mutually exclusive with `QA_FAULT_BIT`.
pub const QA_COMPLETE_BIT: u64 = 0x4000_0000_0000_0000;
/// Mask for the monotonic completed-probe epoch counter (low 32 bits).
pub const QA_EPOCH_MASK: u64 = 0xFFFF_FFFF;

/// Unpacked snapshot of [`AtomicQaLatch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QaLatchSnapshot {
    /// `true` iff a fatal probe or confinement fault has latched.
    pub faulted: bool,
    /// `true` iff the run finished cleanly without faulting.
    pub completed: bool,
    /// Strictly monotonic count of completed probe transitions.
    pub epoch: u32,
}

/// Packs `(faulted, completed, epoch)` into the canonical `u64` latch word.
///
/// Fault dominates completion: if `faulted` is `true`, `QA_COMPLETE_BIT` is cleared.
#[must_use]
pub const fn pack_qa_latch(faulted: bool, completed: bool, epoch: u32) -> u64 {
    let f = if faulted { QA_FAULT_BIT } else { 0 };
    let c = if !faulted && completed {
        QA_COMPLETE_BIT
    } else {
        0
    };
    f | c | (epoch as u64 & QA_EPOCH_MASK)
}

/// Unpacks a raw `u64` latch word into a [`QaLatchSnapshot`].
#[must_use]
pub const fn unpack_qa_latch(word: u64) -> QaLatchSnapshot {
    let faulted = (word & QA_FAULT_BIT) != 0;
    let completed = !faulted && (word & QA_COMPLETE_BIT) != 0;
    let epoch = (word & QA_EPOCH_MASK) as u32;
    QaLatchSnapshot {
        faulted,
        completed,
        epoch,
    }
}

/// Lock-free single-word lifecycle latch for QA probe execution.
pub struct AtomicQaLatch {
    state: AtomicU64,
}

impl Default for AtomicQaLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicQaLatch {
    /// Creates a new idle latch at epoch `0`.
    #[must_use]
    #[cfg(not(all(test, loom)))]
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Creates a new idle latch at epoch `0` (Loom build).
    #[must_use]
    #[cfg(all(test, loom))]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Reads the current snapshot with `Acquire` ordering.
    #[must_use]
    pub fn load(&self) -> QaLatchSnapshot {
        unpack_qa_latch(self.state.load(Ordering::Acquire))
    }

    /// Attempts to advance the probe epoch by `1`.
    ///
    /// Returns `None` if the latch is faulted, already completed, or at `u32::MAX`.
    pub fn try_advance(&self) -> Option<QaLatchSnapshot> {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let snap = unpack_qa_latch(cur);
            if snap.faulted || snap.completed || snap.epoch == u32::MAX {
                return None;
            }
            let next_word = pack_qa_latch(false, false, snap.epoch + 1);
            match self.state.compare_exchange_weak(
                cur,
                next_word,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(unpack_qa_latch(next_word)),
                Err(observed) => cur = observed,
            }
        }
    }

    /// Transitions to the terminal healthy `completed` state if not faulted.
    ///
    /// Returns `None` if the latch is faulted or already completed.
    pub fn try_complete(&self) -> Option<QaLatchSnapshot> {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let snap = unpack_qa_latch(cur);
            if snap.faulted || snap.completed {
                return None;
            }
            let next_word = pack_qa_latch(false, true, snap.epoch);
            match self.state.compare_exchange_weak(
                cur,
                next_word,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(unpack_qa_latch(next_word)),
                Err(observed) => cur = observed,
            }
        }
    }

    /// Absorbing fault latch. Clears `QA_COMPLETE_BIT` and preserves the epoch.
    pub fn latch_fault(&self) -> QaLatchSnapshot {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let snap = unpack_qa_latch(cur);
            let next_word = pack_qa_latch(true, false, snap.epoch);
            if cur == next_word {
                return snap;
            }
            match self.state.compare_exchange_weak(
                cur,
                next_word,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return unpack_qa_latch(next_word),
                Err(observed) => cur = observed,
            }
        }
    }
}
