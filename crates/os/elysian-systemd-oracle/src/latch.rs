//! Lock-free absorbing oracle fault and epoch latch (`#[cfg(all(test, loom))]`).

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};
#[cfg(not(all(test, loom)))]
use std::sync::atomic::{AtomicU64, Ordering};

/// High bit set permanently once an oracle parity failure is latched.
pub const ORACLE_FAULT_BIT: u64 = 1u64 << 63;
/// Bit shift for the 31-bit oracle epoch stored in bits `32..=62`.
pub const ORACLE_EPOCH_SHIFT: u32 = 32;
/// Mask for the 31-bit oracle epoch after shifting right by [`ORACLE_EPOCH_SHIFT`].
pub const ORACLE_EPOCH_MASK: u32 = 0x7FFF_FFFF;
/// Mask for the 32-bit checked-case count stored in bits `0..=31`.
pub const ORACLE_COUNT_MASK: u32 = 0xFFFF_FFFF;

/// Packs `(epoch, checked_count, faulted)` into a single 64-bit atomic word.
#[must_use]
pub const fn pack_oracle_latch(epoch: u32, checked_count: u32, faulted: bool) -> u64 {
    let fault = if faulted { ORACLE_FAULT_BIT } else { 0 };
    let ep = ((epoch & ORACLE_EPOCH_MASK) as u64) << ORACLE_EPOCH_SHIFT;
    fault | ep | (checked_count as u64)
}

/// Unpacks a 64-bit latch word into `(epoch, checked_count, faulted)`.
#[must_use]
pub const fn unpack_oracle_latch(raw: u64) -> (u32, u32, bool) {
    let faulted = (raw & ORACLE_FAULT_BIT) != 0;
    let epoch = ((raw >> ORACLE_EPOCH_SHIFT) as u32) & ORACLE_EPOCH_MASK;
    let checked_count = (raw as u32) & ORACLE_COUNT_MASK;
    (epoch, checked_count, faulted)
}

/// Single-word atomic latch tracking oracle runs with an absorbing fault bit.
pub struct AtomicOracleLatch {
    state: AtomicU64,
}

impl AtomicOracleLatch {
    /// Creates a new initialized latch in the non-faulted state.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new(epoch: u32, checked_count: u32) -> Self {
        Self {
            state: AtomicU64::new(pack_oracle_latch(epoch, checked_count, false)),
        }
    }

    /// Creates a new initialized latch in the non-faulted state (Loom mode).
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new(epoch: u32, checked_count: u32) -> Self {
        Self {
            state: AtomicU64::new(pack_oracle_latch(epoch, checked_count, false)),
        }
    }

    /// Increments the checked-case count while preserving any latched fault.
    pub fn record_checked(&self) -> (u32, u32, bool) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (epoch, count, faulted) = unpack_oracle_latch(cur);
            let next = pack_oracle_latch(epoch, count.saturating_add(1), faulted);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return unpack_oracle_latch(next),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently latches the absorbing fault bit.
    pub fn latch_fault(&self) -> (u32, u32, bool) {
        let prev = self.state.fetch_or(ORACLE_FAULT_BIT, Ordering::AcqRel);
        unpack_oracle_latch(prev | ORACLE_FAULT_BIT)
    }

    /// Returns the current `(epoch, checked_count, faulted)` snapshot.
    #[must_use]
    pub fn snapshot(&self) -> (u32, u32, bool) {
        unpack_oracle_latch(self.state.load(Ordering::Acquire))
    }

    /// Returns `true` once the absorbing fault bit has been set.
    #[must_use]
    pub fn is_faulted(&self) -> bool {
        (self.state.load(Ordering::Acquire) & ORACLE_FAULT_BIT) != 0
    }
}

impl Default for AtomicOracleLatch {
    fn default() -> Self {
        Self::new(0, 0)
    }
}
