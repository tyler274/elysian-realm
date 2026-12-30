//! Single-word lock-free absorbing lifecycle latch for `elynix-rattle`.
//!
//! Layout (`u64`):
//! - bit `0`: absorbing fault flag ([`RATTLE_FAULT_BIT`])
//! - bits `1..=31`: monotonic check epoch ([`RATTLE_EPOCH_MASK`] shifted by [`RATTLE_EPOCH_SHIFT`])
//! - bit `32`: active verification flag ([`RATTLE_ACTIVE_MASK`])

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::RattleError;

/// Absorbing fault bit (bit 0). Once set, it is never cleared.
pub const RATTLE_FAULT_BIT: u64 = 1;
/// Shift for the monotonic 31-bit check epoch.
pub const RATTLE_EPOCH_SHIFT: u32 = 1;
/// Mask for the 31-bit check epoch after shifting right by [`RATTLE_EPOCH_SHIFT`].
pub const RATTLE_EPOCH_MASK: u64 = 0x7FFF_FFFF;
/// Active verification flag (bit 32).
pub const RATTLE_ACTIVE_MASK: u64 = 1u64 << 32;

/// Packs `(active, epoch, faulted)` into one `u64` latch word.
#[must_use]
pub const fn pack_rattle_latch(active: bool, epoch: u32, faulted: bool) -> u64 {
    let a = if active { RATTLE_ACTIVE_MASK } else { 0 };
    let e = ((epoch as u64) & RATTLE_EPOCH_MASK) << RATTLE_EPOCH_SHIFT;
    let f = if faulted { RATTLE_FAULT_BIT } else { 0 };
    a | e | f
}

/// Unpacks a `u64` latch word into `(active, epoch, faulted)`.
#[must_use]
pub const fn unpack_rattle_latch(word: u64) -> (bool, u32, bool) {
    let active = (word & RATTLE_ACTIVE_MASK) != 0;
    let epoch = ((word >> RATTLE_EPOCH_SHIFT) & RATTLE_EPOCH_MASK) as u32;
    let faulted = (word & RATTLE_FAULT_BIT) != 0;
    (active, epoch, faulted)
}

/// Single-word lock-free absorbing latch tracking `.rt` checking epochs.
pub struct AtomicRattleLatch {
    word: AtomicU64,
}

impl AtomicRattleLatch {
    /// Creates an idle, unfaulted latch at epoch `0`.
    #[cfg(not(loom))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates an idle, unfaulted latch at epoch `0` (Loom variant).
    #[cfg(loom)]
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Returns the raw packed state word.
    #[must_use]
    pub fn load(&self) -> u64 {
        self.word.load(Ordering::Acquire)
    }

    /// Returns `true` when the absorbing fault bit is set.
    #[must_use]
    pub fn is_faulted(&self) -> bool {
        (self.load() & RATTLE_FAULT_BIT) != 0
    }

    /// Permanently sets the absorbing fault bit.
    pub fn trip_fault(&self) {
        self.word.fetch_or(RATTLE_FAULT_BIT, Ordering::AcqRel);
    }

    /// Advances the check epoch monotonically unless faulted or saturated.
    pub fn advance_epoch(&self) -> Result<u32, RattleError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (active, epoch, faulted) = unpack_rattle_latch(cur);
            if faulted || epoch == RATTLE_EPOCH_MASK as u32 {
                return Err(RattleError::Faulted);
            }
            let next = pack_rattle_latch(active, epoch + 1, false);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(epoch + 1),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Sets the active flag without clearing a latched fault.
    pub fn set_active(&self, active: bool) -> Result<(), RattleError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (_, epoch, faulted) = unpack_rattle_latch(cur);
            if faulted {
                return Err(RattleError::Faulted);
            }
            let next = pack_rattle_latch(active, epoch, false);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(()),
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Default for AtomicRattleLatch {
    fn default() -> Self {
        Self::new()
    }
}
