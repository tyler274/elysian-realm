//! Lock-free absorbing latch for PulseAudio native protocol health and epoch.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Sticky fault bit packed in bit 0 of the latch word.
pub const PULSE_FAULT_BIT: u64 = 1;

/// Left shift applied to the monotonic epoch counter.
pub const PULSE_EPOCH_SHIFT: u32 = 1;

/// Maximum representable 63-bit epoch counter.
pub const PULSE_MAX_EPOCH: u64 = (1u64 << 63) - 1;

/// Packs `(epoch, faulted)` into a single 64-bit word.
#[must_use]
pub const fn pack_pulse_latch(epoch: u64, faulted: bool) -> u64 {
    let clamped = if epoch > PULSE_MAX_EPOCH {
        PULSE_MAX_EPOCH
    } else {
        epoch
    };
    (clamped << PULSE_EPOCH_SHIFT) | (faulted as u64)
}

/// Unpacks `(epoch, faulted)` from a 64-bit latch word.
#[must_use]
pub const fn unpack_pulse_latch(raw: u64) -> (u64, bool) {
    (raw >> PULSE_EPOCH_SHIFT, (raw & PULSE_FAULT_BIT) != 0)
}

/// Lock-free atomic latch with monotonic epoch and absorbing fault bit.
pub struct AtomicPulseLatch {
    state: AtomicU64,
}

impl AtomicPulseLatch {
    /// Creates a healthy latch at epoch 0.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Creates a healthy latch at epoch 0 (non-`const` under Loom).
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Reads the current `(epoch, faulted)` snapshot with `Acquire` ordering.
    #[must_use]
    pub fn snapshot(&self) -> (u64, bool) {
        unpack_pulse_latch(self.state.load(Ordering::Acquire))
    }

    /// Advances the epoch monotonically (saturating at [`PULSE_MAX_EPOCH`]) while preserving any sticky fault bit.
    pub fn advance_epoch(&self) -> (u64, bool) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (epoch, faulted) = unpack_pulse_latch(cur);
            let next_epoch = if epoch < PULSE_MAX_EPOCH {
                epoch + 1
            } else {
                epoch
            };
            let next = pack_pulse_latch(next_epoch, faulted);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return (next_epoch, faulted),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Latches the sticky fault bit permanently while preserving the epoch.
    pub fn latch_fault(&self) -> (u64, bool) {
        let prev = self.state.fetch_or(PULSE_FAULT_BIT, Ordering::AcqRel);
        let (epoch, _) = unpack_pulse_latch(prev);
        (epoch, true)
    }
}

impl Default for AtomicPulseLatch {
    fn default() -> Self {
        Self::new()
    }
}
