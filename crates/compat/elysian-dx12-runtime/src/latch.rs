//! Lock-free absorbing fault and pipeline-epoch latch (`#[cfg(all(test, loom))]`).

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// High bit set permanently once a fatal DX12 device or cache fault occurs.
pub const DX12_FAULT_BIT: u64 = 1u64 << 63;
/// Bit shift for the 31-bit cache epoch stored in bits `32..=62`.
pub const DX12_EPOCH_SHIFT: u32 = 32;
/// Mask for the 31-bit cache epoch after shifting right by [`DX12_EPOCH_SHIFT`].
pub const DX12_EPOCH_MASK: u32 = 0x7FFF_FFFF;
/// Mask for the 32-bit compiled pipeline count stored in bits `0..=31`.
pub const DX12_COMPILED_MASK: u32 = 0xFFFF_FFFF;

/// Packs `(epoch, compiled, faulted)` into a single 64-bit atomic word.
pub const fn pack_dx12_latch(epoch: u32, compiled: u32, faulted: bool) -> u64 {
    let fault = if faulted { DX12_FAULT_BIT } else { 0 };
    let ep = ((epoch & DX12_EPOCH_MASK) as u64) << DX12_EPOCH_SHIFT;
    fault | ep | (compiled as u64)
}

/// Unpacks a 64-bit latch word into `(epoch, compiled, faulted)`.
pub const fn unpack_dx12_latch(raw: u64) -> (u32, u32, bool) {
    let faulted = (raw & DX12_FAULT_BIT) != 0;
    let epoch = ((raw >> DX12_EPOCH_SHIFT) as u32) & DX12_EPOCH_MASK;
    let compiled = (raw as u32) & DX12_COMPILED_MASK;
    (epoch, compiled, faulted)
}

/// Single-word atomic latch with an absorbing fault bit.
pub struct AtomicDx12Latch {
    state: AtomicU64,
}

impl AtomicDx12Latch {
    /// Creates a new initialized latch in the non-faulted state.
    #[cfg(not(all(test, loom)))]
    pub const fn new(epoch: u32, compiled: u32) -> Self {
        Self {
            state: AtomicU64::new(pack_dx12_latch(epoch, compiled, false)),
        }
    }

    /// Creates a new initialized latch in the non-faulted state (Loom test mode).
    #[cfg(all(test, loom))]
    pub fn new(epoch: u32, compiled: u32) -> Self {
        Self {
            state: AtomicU64::new(pack_dx12_latch(epoch, compiled, false)),
        }
    }

    /// Increments the compiled pipeline count saturating at `u32::MAX` while preserving fault state.
    pub fn record_pipeline_compiled(&self) -> (u32, u32, bool) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (epoch, compiled, faulted) = unpack_dx12_latch(cur);
            let next = pack_dx12_latch(epoch, compiled.saturating_add(1), faulted);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return unpack_dx12_latch(next),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Advances the shader cache epoch while preserving fault state.
    pub fn advance_epoch(&self) -> (u32, u32, bool) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (epoch, compiled, faulted) = unpack_dx12_latch(cur);
            let next_epoch = epoch.saturating_add(1) & DX12_EPOCH_MASK;
            let next = pack_dx12_latch(next_epoch, compiled, faulted);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return unpack_dx12_latch(next),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently latches the absorbing fault bit.
    pub fn latch_fault(&self) -> (u32, u32, bool) {
        let prev = self.state.fetch_or(DX12_FAULT_BIT, Ordering::AcqRel);
        unpack_dx12_latch(prev | DX12_FAULT_BIT)
    }

    /// Loads the current `(epoch, compiled, faulted)` snapshot.
    pub fn snapshot(&self) -> (u32, u32, bool) {
        unpack_dx12_latch(self.state.load(Ordering::Acquire))
    }

    /// Returns `true` once the absorbing fault bit has been set.
    pub fn is_faulted(&self) -> bool {
        (self.state.load(Ordering::Acquire) & DX12_FAULT_BIT) != 0
    }
}

impl Default for AtomicDx12Latch {
    fn default() -> Self {
        Self::new(0, 0)
    }
}
