//! Lock-free absorbing DSL lowering fault and epoch latch (`#[cfg(all(test, loom))]`).

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};
#[cfg(not(all(test, loom)))]
use std::sync::atomic::{AtomicU64, Ordering};

/// High bit set permanently once a DSL policy fault is latched.
pub const DSL_FAULT_BIT: u64 = 1u64 << 63;
/// Bit shift for the 31-bit DSL epoch stored in bits `32..=62`.
pub const DSL_EPOCH_SHIFT: u32 = 32;
/// Mask for the 31-bit DSL epoch after shifting right by [`DSL_EPOCH_SHIFT`].
pub const DSL_EPOCH_MASK: u32 = 0x7FFF_FFFF;
/// Mask for the 32-bit compiled derivation count stored in bits `0..=31`.
pub const DSL_COUNT_MASK: u32 = 0xFFFF_FFFF;

/// Packs `(epoch, compiled_count, faulted)` into a single 64-bit atomic word.
#[must_use]
pub const fn pack_dsl_latch(epoch: u32, compiled_count: u32, faulted: bool) -> u64 {
    let fault = if faulted { DSL_FAULT_BIT } else { 0 };
    let ep = ((epoch & DSL_EPOCH_MASK) as u64) << DSL_EPOCH_SHIFT;
    fault | ep | (compiled_count as u64)
}

/// Unpacks a 64-bit latch word into `(epoch, compiled_count, faulted)`.
#[must_use]
pub const fn unpack_dsl_latch(raw: u64) -> (u32, u32, bool) {
    let faulted = (raw & DSL_FAULT_BIT) != 0;
    let epoch = ((raw >> DSL_EPOCH_SHIFT) as u32) & DSL_EPOCH_MASK;
    let compiled_count = (raw as u32) & DSL_COUNT_MASK;
    (epoch, compiled_count, faulted)
}

/// Single-word atomic latch guarding concurrent DSL compilation passes.
pub struct AtomicDslLatch {
    state: AtomicU64,
}

impl AtomicDslLatch {
    /// Creates a new initialized latch in the non-faulted state.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new(epoch: u32, compiled_count: u32) -> Self {
        Self {
            state: AtomicU64::new(pack_dsl_latch(epoch, compiled_count, false)),
        }
    }

    /// Creates a new initialized latch in the non-faulted state (Loom mode).
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new(epoch: u32, compiled_count: u32) -> Self {
        Self {
            state: AtomicU64::new(pack_dsl_latch(epoch, compiled_count, false)),
        }
    }

    /// Increments the compiled derivation count while preserving any latched fault.
    pub fn record_compiled(&self) -> (u32, u32, bool) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (epoch, count, faulted) = unpack_dsl_latch(cur);
            let next = pack_dsl_latch(epoch, count.saturating_add(1), faulted);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return unpack_dsl_latch(next),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently latches the absorbing fault bit.
    pub fn latch_fault(&self) -> (u32, u32, bool) {
        let prev = self.state.fetch_or(DSL_FAULT_BIT, Ordering::AcqRel);
        unpack_dsl_latch(prev | DSL_FAULT_BIT)
    }

    /// Returns the current `(epoch, compiled_count, faulted)` snapshot.
    #[must_use]
    pub fn snapshot(&self) -> (u32, u32, bool) {
        unpack_dsl_latch(self.state.load(Ordering::Acquire))
    }

    /// Returns `true` once the absorbing fault bit has been set.
    #[must_use]
    pub fn is_faulted(&self) -> bool {
        (self.state.load(Ordering::Acquire) & DSL_FAULT_BIT) != 0
    }
}

impl Default for AtomicDslLatch {
    fn default() -> Self {
        Self::new(0, 0)
    }
}
