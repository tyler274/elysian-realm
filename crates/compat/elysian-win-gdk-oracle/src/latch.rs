//! Lock-free single-word oracle run counter with permanent absorbing fault flag.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Absorbing fault bit in [`AtomicOracleLatch`].
pub const ORACLE_FAULT_BIT: u64 = 0x8000_0000_0000_0000;
/// Lower 32-bit completed oracle run counter mask.
pub const ORACLE_RUN_MASK: u64 = 0xFFFF_FFFF;

/// Packs `(faulted, runs)` into one `u64` word.
#[inline]
#[must_use]
pub const fn pack_oracle_latch(faulted: bool, runs: u32) -> u64 {
    (if faulted { ORACLE_FAULT_BIT } else { 0 }) | (runs as u64)
}

/// Unpacks `(faulted, runs)` from one `u64` word.
#[inline]
#[must_use]
pub const fn unpack_oracle_latch(word: u64) -> (bool, u32) {
    (
        (word & ORACLE_FAULT_BIT) != 0,
        (word & ORACLE_RUN_MASK) as u32,
    )
}

/// Lock-free oracle run counter with a permanent absorbing fault bit.
pub struct AtomicOracleLatch {
    state: AtomicU64,
}

impl AtomicOracleLatch {
    /// Creates a clean latch at `(false, 0)`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Reads `(faulted, runs)` with `Acquire` ordering.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> (bool, u32) {
        unpack_oracle_latch(self.state.load(Ordering::Acquire))
    }

    /// Increments the run counter while preserving any latched fault.
    pub fn record_run(&self) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (faulted, runs) = unpack_oracle_latch(cur);
            let next = pack_oracle_latch(faulted, runs.saturating_add(1));
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently latches the absorbing fault bit.
    pub fn latch_fault(&self) {
        self.state.fetch_or(ORACLE_FAULT_BIT, Ordering::AcqRel);
    }
}

impl Default for AtomicOracleLatch {
    fn default() -> Self {
        Self::new()
    }
}
