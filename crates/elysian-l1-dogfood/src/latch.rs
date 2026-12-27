//! Lock-free absorbing latch tracking dogfood trial epochs and fault state.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Sticky dogfood-failure bit packed in bit 0 of the latch word.
pub const DOGFOOD_FAULT_BIT: u64 = 1;
/// Left shift applied to the monotonic trial epoch counter.
pub const DOGFOOD_EPOCH_SHIFT: u32 = 1;
/// Maximum representable 63-bit epoch counter.
pub const DOGFOOD_MAX_EPOCH: u64 = 9_223_372_036_854_775_807;

/// Lock-free atomic latch with monotonic epoch and absorbing fault bit.
pub struct AtomicDogfoodLatch {
    state: AtomicU64,
}

impl Default for AtomicDogfoodLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicDogfoodLatch {
    /// Creates a healthy latch at epoch `0`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Creates a healthy latch at epoch `0` under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Reads `(epoch, faulted)` with `Acquire` ordering.
    #[must_use]
    pub fn snapshot(&self) -> (u64, bool) {
        let raw = self.state.load(Ordering::Acquire);
        (raw >> DOGFOOD_EPOCH_SHIFT, (raw & DOGFOOD_FAULT_BIT) != 0)
    }

    /// Advances epoch monotonically while preserving any sticky fault bit.
    pub fn record_trial(&self) -> (u64, bool) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let epoch = cur >> DOGFOOD_EPOCH_SHIFT;
            let fault = cur & DOGFOOD_FAULT_BIT;
            let next_epoch = if epoch < DOGFOOD_MAX_EPOCH {
                epoch + 1
            } else {
                epoch
            };
            let next = (next_epoch << DOGFOOD_EPOCH_SHIFT) | fault;
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return (next_epoch, fault != 0),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently latches the fault bit while preserving epoch monotonicity.
    pub fn latch_fault(&self) -> (u64, bool) {
        let prev = self.state.fetch_or(DOGFOOD_FAULT_BIT, Ordering::AcqRel);
        (prev >> DOGFOOD_EPOCH_SHIFT, true)
    }
}
