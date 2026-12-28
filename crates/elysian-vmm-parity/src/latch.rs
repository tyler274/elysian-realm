//! Single-word atomic VMM parity latch (`core`/`loom` compatible).
//!
//! Bit layout of the 64-bit state word:
//! - bit `0`: `GFX_DETACHED_BIT` (absorbing)
//! - bit `1`: `XHCI_DETACHED_BIT` (absorbing)
//! - bit `2`: `PFLASH_LOCKED_BIT` (absorbing)
//! - bit `3`: `AUDIT_FAILED_BIT` (absorbing)
//! - bits `16..48`: monotonic transition epoch

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Absorbing bit indicating GPU surprise detach.
pub const GFX_DETACHED_BIT: u64 = 1 << 0;
/// Absorbing bit indicating xHCI surprise detach.
pub const XHCI_DETACHED_BIT: u64 = 1 << 1;
/// Absorbing bit indicating SMM `pflash` lock-down.
pub const PFLASH_LOCKED_BIT: u64 = 1 << 2;
/// Absorbing bit indicating an audit check failure.
pub const AUDIT_FAILED_BIT: u64 = 1 << 3;
/// Bit shift of the 32-bit monotonic transition epoch.
pub const EPOCH_SHIFT: u32 = 16;

/// Decoded snapshot of [`AtomicVmmParityState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmmParitySnapshot {
    /// Whether the virtual GPU is detached.
    pub gfx_detached: bool,
    /// Whether the virtual xHCI controller is detached.
    pub xhci_detached: bool,
    /// Whether SMM `pflash` is irreversibly locked down.
    pub pflash_locked: bool,
    /// Whether any audit invariant failed.
    pub audit_failed: bool,
    /// Monotonic saturating transition epoch.
    pub epoch: u32,
}

impl VmmParitySnapshot {
    /// Decodes a raw 64-bit latch word.
    #[must_use]
    pub const fn from_word(word: u64) -> Self {
        Self {
            gfx_detached: (word & GFX_DETACHED_BIT) != 0,
            xhci_detached: (word & XHCI_DETACHED_BIT) != 0,
            pflash_locked: (word & PFLASH_LOCKED_BIT) != 0,
            audit_failed: (word & AUDIT_FAILED_BIT) != 0,
            epoch: (word >> EPOCH_SHIFT) as u32,
        }
    }

    /// Encodes this snapshot into its canonical 64-bit latch word.
    #[must_use]
    pub const fn to_word(self) -> u64 {
        (if self.gfx_detached {
            GFX_DETACHED_BIT
        } else {
            0
        }) | (if self.xhci_detached {
            XHCI_DETACHED_BIT
        } else {
            0
        }) | (if self.pflash_locked {
            PFLASH_LOCKED_BIT
        } else {
            0
        }) | (if self.audit_failed {
            AUDIT_FAILED_BIT
        } else {
            0
        }) | ((self.epoch as u64) << EPOCH_SHIFT)
    }
}

/// Lock-free single-word atomic latch for `elysian-vmm-parity`.
#[derive(Debug)]
pub struct AtomicVmmParityState {
    word: AtomicU64,
}

impl Default for AtomicVmmParityState {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicVmmParityState {
    /// Creates a new zeroed latch at epoch `0`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates a new zeroed latch at epoch `0`.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Loads the current decoded snapshot with `Acquire` ordering.
    #[must_use]
    pub fn snapshot(&self) -> VmmParitySnapshot {
        VmmParitySnapshot::from_word(self.word.load(Ordering::Acquire))
    }

    fn set_absorbing_bits(&self, bits: u64) -> VmmParitySnapshot {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let snap = VmmParitySnapshot::from_word(cur);
            if (cur & bits) == bits {
                return snap;
            }
            let next_word = (cur | bits) & 0xFFFF;
            let next_epoch = snap.epoch.saturating_add(1);
            let candidate = next_word | ((next_epoch as u64) << EPOCH_SHIFT);
            match self.word.compare_exchange_weak(
                cur,
                candidate,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return VmmParitySnapshot::from_word(candidate),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Irreversibly sets both `GFX_DETACHED_BIT` and `XHCI_DETACHED_BIT`.
    pub fn detach_all(&self) -> VmmParitySnapshot {
        self.set_absorbing_bits(GFX_DETACHED_BIT | XHCI_DETACHED_BIT)
    }

    /// Irreversibly sets `PFLASH_LOCKED_BIT`.
    pub fn lock_pflash(&self) -> VmmParitySnapshot {
        self.set_absorbing_bits(PFLASH_LOCKED_BIT)
    }

    /// Irreversibly sets `AUDIT_FAILED_BIT`.
    pub fn record_audit_failure(&self) -> VmmParitySnapshot {
        self.set_absorbing_bits(AUDIT_FAILED_BIT)
    }
}
