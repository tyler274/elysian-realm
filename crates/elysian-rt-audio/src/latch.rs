//! Lock-free single-word audio xrun counter with permanent absorbing fault flag.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Absorbing fault bit in [`AtomicAudioLatch`].
pub const AUDIO_FAULT_BIT: u64 = 0x8000_0000_0000_0000;
/// Lower 32-bit xrun counter mask.
pub const AUDIO_XRUN_MASK: u64 = 0xFFFF_FFFF;

/// Packs `(faulted, xruns)` into one `u64` word.
#[inline]
#[must_use]
pub const fn pack_audio_latch(faulted: bool, xruns: u32) -> u64 {
    (if faulted { AUDIO_FAULT_BIT } else { 0 }) | (xruns as u64)
}

/// Unpacks `(faulted, xruns)` from one `u64` word.
#[inline]
#[must_use]
pub const fn unpack_audio_latch(word: u64) -> (bool, u32) {
    (
        (word & AUDIO_FAULT_BIT) != 0,
        (word & AUDIO_XRUN_MASK) as u32,
    )
}

/// Lock-free xrun counter with a permanent absorbing fault bit.
pub struct AtomicAudioLatch {
    state: AtomicU64,
}

impl AtomicAudioLatch {
    /// Creates a clean latch at `(false, 0)`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Reads `(faulted, xruns)` with `Acquire` ordering.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> (bool, u32) {
        unpack_audio_latch(self.state.load(Ordering::Acquire))
    }

    /// Increments the xrun counter (saturating) while preserving any latched fault.
    pub fn record_xrun(&self) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (faulted, xruns) = unpack_audio_latch(cur);
            let next = pack_audio_latch(faulted, xruns.saturating_add(1));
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
        self.state.fetch_or(AUDIO_FAULT_BIT, Ordering::AcqRel);
    }
}

impl Default for AtomicAudioLatch {
    fn default() -> Self {
        Self::new()
    }
}
