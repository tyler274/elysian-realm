//! Single-word lock-free absorbing fault latch for AnTT bridge operations.
//!
//! Layout:
//! - bit 63: absorbing `ANTT_FAULT_BIT`
//! - bits 62..32: saturating monotonic epoch (`ANTT_EPOCH_MASK`)
//! - bits 31..0: active job count (`ANTT_ACTIVE_MASK`)

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Irreversible absorbing fault bit (MSB).
pub const ANTT_FAULT_BIT: u64 = 1u64 << 63;
/// Bit shift of the 31-bit saturating monotonic epoch.
pub const ANTT_EPOCH_SHIFT: u32 = 32;
/// Mask for the 31-bit monotonic epoch after right shift.
pub const ANTT_EPOCH_MASK: u64 = 0x7FFF_FFFF;
/// Mask for the 32-bit active job count.
pub const ANTT_ACTIVE_MASK: u64 = 0xFFFF_FFFF;

/// Packs `(faulted, epoch, active)` into a single 64-bit word.
#[must_use]
pub const fn pack_antt_latch(faulted: bool, epoch: u32, active: u32) -> u64 {
    let f = if faulted { ANTT_FAULT_BIT } else { 0 };
    let e = ((epoch as u64) & ANTT_EPOCH_MASK) << ANTT_EPOCH_SHIFT;
    let a = (active as u64) & ANTT_ACTIVE_MASK;
    f | e | a
}

/// Unpacks a 64-bit latch word into `(faulted, epoch, active)`.
#[must_use]
pub const fn unpack_antt_latch(word: u64) -> (bool, u32, u32) {
    let faulted = (word & ANTT_FAULT_BIT) != 0;
    let epoch = ((word >> ANTT_EPOCH_SHIFT) & ANTT_EPOCH_MASK) as u32;
    let active = (word & ANTT_ACTIVE_MASK) as u32;
    (faulted, epoch, active)
}

/// Lock-free single-word lifecycle latch guarding AnTT verification runs.
pub struct AtomicAnttLatch {
    word: AtomicU64,
}

impl AtomicAnttLatch {
    /// Creates a clean initial latch with zero epoch and zero active jobs.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates a clean initial latch (Loom variant).
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Reads `(faulted, epoch, active)`.
    #[must_use]
    pub fn snapshot(&self) -> (bool, u32, u32) {
        unpack_antt_latch(self.word.load(Ordering::Acquire))
    }

    /// Acquires one active job slot unless faulted or saturated.
    pub fn try_enter(&self) -> bool {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (faulted, epoch, active) = unpack_antt_latch(cur);
            if faulted || active == u32::MAX {
                return false;
            }
            let next = pack_antt_latch(false, epoch, active + 1);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Releases one active job slot and saturates `epoch` forward by 1.
    pub fn leave(&self) {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (faulted, epoch, active) = unpack_antt_latch(cur);
            let next_epoch = if epoch < (ANTT_EPOCH_MASK as u32) {
                epoch + 1
            } else {
                epoch
            };
            let next_active = active.saturating_sub(1);
            let next = pack_antt_latch(faulted, next_epoch, next_active);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently latches the absorbing fault bit.
    pub fn trip_fault(&self) {
        self.word.fetch_or(ANTT_FAULT_BIT, Ordering::AcqRel);
    }

    /// Returns `true` when permanently faulted.
    #[must_use]
    pub fn is_faulted(&self) -> bool {
        (self.word.load(Ordering::Acquire) & ANTT_FAULT_BIT) != 0
    }
}

impl Default for AtomicAnttLatch {
    fn default() -> Self {
        Self::new()
    }
}
