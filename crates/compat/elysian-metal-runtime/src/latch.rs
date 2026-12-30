//! Lock-free absorbing fault and shader-epoch latch (`#[cfg(all(test, loom))]`).

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// High bit set permanently once a fatal Metal lowering or heap fault occurs.
pub const METAL_FAULT_BIT: u64 = 1u64 << 63;
/// Bit shift for the 31-bit pipeline epoch stored in bits `32..=62`.
pub const METAL_EPOCH_SHIFT: u32 = 32;
/// Mask for the 31-bit pipeline epoch after shifting right by [`METAL_EPOCH_SHIFT`].
pub const METAL_EPOCH_MASK: u32 = 0x7FFF_FFFF;
/// Mask for the 32-bit compiled shader count stored in bits `0..=31`.
pub const METAL_COMPILED_MASK: u32 = 0xFFFF_FFFF;

/// Packs `(epoch, compiled, faulted)` into a single 64-bit atomic word.
#[must_use]
pub const fn pack_metal_latch(epoch: u32, compiled: u32, faulted: bool) -> u64 {
    let fault = if faulted { METAL_FAULT_BIT } else { 0 };
    let ep = ((epoch & METAL_EPOCH_MASK) as u64) << METAL_EPOCH_SHIFT;
    fault | ep | (compiled as u64)
}

/// Unpacks a 64-bit latch word into `(epoch, compiled, faulted)`.
#[must_use]
pub const fn unpack_metal_latch(raw: u64) -> (u32, u32, bool) {
    let faulted = (raw & METAL_FAULT_BIT) != 0;
    let epoch = ((raw >> METAL_EPOCH_SHIFT) as u32) & METAL_EPOCH_MASK;
    let compiled = (raw as u32) & METAL_COMPILED_MASK;
    (epoch, compiled, faulted)
}

/// Single-word atomic latch with an absorbing fault bit.
pub struct AtomicMetalLatch {
    state: AtomicU64,
}

impl AtomicMetalLatch {
    /// Creates a new initialized latch in the non-faulted state.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new(epoch: u32, compiled: u32) -> Self {
        Self {
            state: AtomicU64::new(pack_metal_latch(epoch, compiled, false)),
        }
    }

    /// Creates a new initialized latch in the non-faulted state (Loom test mode).
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new(epoch: u32, compiled: u32) -> Self {
        Self {
            state: AtomicU64::new(pack_metal_latch(epoch, compiled, false)),
        }
    }

    /// Increments the compiled shader count saturating at `u32::MAX` while preserving fault state.
    pub fn record_shader_compiled(&self) -> (u32, u32, bool) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (epoch, compiled, faulted) = unpack_metal_latch(cur);
            let next = pack_metal_latch(epoch, compiled.saturating_add(1), faulted);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return unpack_metal_latch(next),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently latches the absorbing fault bit.
    pub fn latch_fault(&self) -> (u32, u32, bool) {
        let prev = self.state.fetch_or(METAL_FAULT_BIT, Ordering::AcqRel);
        unpack_metal_latch(prev | METAL_FAULT_BIT)
    }

    /// Loads the current `(epoch, compiled, faulted)` snapshot.
    #[must_use]
    pub fn snapshot(&self) -> (u32, u32, bool) {
        unpack_metal_latch(self.state.load(Ordering::Acquire))
    }

    /// Returns `true` once the absorbing fault bit has been set.
    #[must_use]
    pub fn is_faulted(&self) -> bool {
        (self.state.load(Ordering::Acquire) & METAL_FAULT_BIT) != 0
    }
}

impl Default for AtomicMetalLatch {
    fn default() -> Self {
        Self::new(0, 0)
    }
}
