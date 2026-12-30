//! Lock-free absorbing `x86-model` oracle fault and epoch latch (`#[cfg(all(test, loom))]`).

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};
#[cfg(not(all(test, loom)))]
use std::sync::atomic::{AtomicU64, Ordering};

/// High bit set permanently once an `x86-model` oracle failure is latched.
pub const X86_ORACLE_FAULT_BIT: u64 = 0x8000_0000_0000_0000;
/// Bit shift for the 31-bit oracle epoch stored in bits `32..=62`.
pub const X86_ORACLE_EPOCH_SHIFT: u32 = 32;
/// Mask for the 31-bit oracle epoch after shifting right by [`X86_ORACLE_EPOCH_SHIFT`].
pub const X86_ORACLE_EPOCH_MASK: u32 = 0x7FFF_FFFF;
/// Mask for the 32-bit step count stored in bits `0..=31`.
pub const X86_ORACLE_COUNT_MASK: u32 = 0xFFFF_FFFF;

/// Packs `(epoch, step_count, faulted)` into a single 64-bit atomic word.
#[must_use]
pub const fn pack_oracle_latch(epoch: u32, step_count: u32, faulted: bool) -> u64 {
    let fault = if faulted { X86_ORACLE_FAULT_BIT } else { 0 };
    let ep = ((epoch & X86_ORACLE_EPOCH_MASK) as u64) << X86_ORACLE_EPOCH_SHIFT;
    fault | ep | (step_count as u64)
}

/// Unpacks a 64-bit latch word into `(epoch, step_count, faulted)`.
#[must_use]
pub const fn unpack_oracle_latch(raw: u64) -> (u32, u32, bool) {
    let faulted = (raw & X86_ORACLE_FAULT_BIT) != 0;
    let epoch = ((raw >> X86_ORACLE_EPOCH_SHIFT) as u32) & X86_ORACLE_EPOCH_MASK;
    let step_count = (raw as u32) & X86_ORACLE_COUNT_MASK;
    (epoch, step_count, faulted)
}

/// Single-word lock-free atomic latch guarding `x86-model` oracle runs.
///
/// Once [`X86_ORACLE_FAULT_BIT`] is set, the fault state is strictly absorbing:
/// subsequent calls to [`Self::record_step`] and [`Self::advance_epoch`] leave
/// the packed word unchanged.
pub struct AtomicX86OracleLatch {
    state: AtomicU64,
}

impl AtomicX86OracleLatch {
    /// Creates a new initialized latch in the non-faulted state.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new(epoch: u32, step_count: u32) -> Self {
        Self {
            state: AtomicU64::new(pack_oracle_latch(epoch, step_count, false)),
        }
    }

    /// Creates a new initialized latch in the non-faulted state (Loom mode).
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new(epoch: u32, step_count: u32) -> Self {
        Self {
            state: AtomicU64::new(pack_oracle_latch(epoch, step_count, false)),
        }
    }

    /// Increments the step counter unless the absorbing fault bit is already set.
    pub fn record_step(&self) -> (u32, u32, bool) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (epoch, count, faulted) = unpack_oracle_latch(cur);
            if faulted {
                return (epoch, count, true);
            }
            let next = pack_oracle_latch(epoch, count.saturating_add(1), false);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return unpack_oracle_latch(next),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Advances the epoch counter and resets the step counter unless faulted.
    pub fn advance_epoch(&self) -> (u32, u32, bool) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (epoch, count, faulted) = unpack_oracle_latch(cur);
            if faulted {
                return (epoch, count, true);
            }
            let next_epoch = epoch.saturating_add(1) & X86_ORACLE_EPOCH_MASK;
            let next = pack_oracle_latch(next_epoch, 0, false);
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
    pub fn trip_fault(&self) -> (u32, u32, bool) {
        let prev = self.state.fetch_or(X86_ORACLE_FAULT_BIT, Ordering::AcqRel);
        unpack_oracle_latch(prev | X86_ORACLE_FAULT_BIT)
    }

    /// Returns the current `(epoch, step_count, faulted)` snapshot.
    #[must_use]
    pub fn snapshot(&self) -> (u32, u32, bool) {
        unpack_oracle_latch(self.state.load(Ordering::Acquire))
    }

    /// Returns `true` once the absorbing fault bit has been set.
    #[must_use]
    pub fn is_faulted(&self) -> bool {
        (self.state.load(Ordering::Acquire) & X86_ORACLE_FAULT_BIT) != 0
    }
}

impl Default for AtomicX86OracleLatch {
    fn default() -> Self {
        Self::new(0, 0)
    }
}
