//! Single-word lock-free absorbing latch tracking UEFI exit/fault and `map_key`.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Absorbing fault bit (MSB).
pub const UEFI_FAULT_BIT: u64 = 0x8000_0000_0000_0000;
/// Absorbing `ExitBootServices`-completed bit.
pub const UEFI_EXITED_BIT: u64 = 0x4000_0000_0000_0000;
/// Mask for the 62-bit monotonic `map_key`.
pub const UEFI_MAP_KEY_MASK: u64 = 0x3FFF_FFFF_FFFF_FFFF;

/// Packs `(faulted, exited, map_key)` into one `u64` latch word.
#[must_use]
pub const fn pack_uefi_latch(faulted: bool, exited: bool, map_key: u64) -> u64 {
    let f = if faulted { UEFI_FAULT_BIT } else { 0 };
    let e = if exited { UEFI_EXITED_BIT } else { 0 };
    f | e | (map_key & UEFI_MAP_KEY_MASK)
}

/// Unpacks a `u64` latch word into `(faulted, exited, map_key)`.
#[must_use]
pub const fn unpack_uefi_latch(word: u64) -> (bool, bool, u64) {
    (
        (word & UEFI_FAULT_BIT) != 0,
        (word & UEFI_EXITED_BIT) != 0,
        word & UEFI_MAP_KEY_MASK,
    )
}

/// Lock-free single-word latch where `exited` and `faulted` are irreversible.
#[derive(Debug)]
pub struct AtomicUefiLatch {
    word: AtomicU64,
}

impl AtomicUefiLatch {
    /// Creates a new active latch with `initial_map_key`.
    #[must_use]
    pub fn new(initial_map_key: u64) -> Self {
        Self {
            word: AtomicU64::new(pack_uefi_latch(false, false, initial_map_key)),
        }
    }

    /// Reads `(faulted, exited, map_key)`.
    #[must_use]
    pub fn snapshot(&self) -> (bool, bool, u64) {
        unpack_uefi_latch(self.word.load(Ordering::Acquire))
    }

    /// Monotonically advances `map_key` if neither exited nor faulted.
    pub fn set_map_key(&self, next_key: u64) -> bool {
        let clamped = next_key & UEFI_MAP_KEY_MASK;
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (faulted, exited, key) = unpack_uefi_latch(cur);
            if faulted || exited || clamped <= key {
                return false;
            }
            let next = pack_uefi_latch(false, false, clamped);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Atomically transitions to `Exited` if active and `expected_key` matches.
    pub fn try_exit(&self, expected_key: u64) -> bool {
        let clamped = expected_key & UEFI_MAP_KEY_MASK;
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (faulted, exited, key) = unpack_uefi_latch(cur);
            if faulted || exited || key != clamped {
                return false;
            }
            let next = pack_uefi_latch(false, true, key);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently latches the fault bit while preserving `exited` and `map_key`.
    pub fn latch_fault(&self) {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (faulted, exited, key) = unpack_uefi_latch(cur);
            if faulted {
                return;
            }
            let next = pack_uefi_latch(true, exited, key);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }
}
