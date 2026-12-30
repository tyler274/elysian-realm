//! Single-word lock-free absorbing latch for the vGSP control plane.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Absorbing fault bit; permanently blocks new binds and host rebinds.
pub const CTL_FAULT_BIT: u64 = 0x8000_0000_0000_0000_u64;
/// Bit set once host-restore trap and FLR rollback are armed.
pub const CTL_RESTORE_ARMED_BIT: u64 = 0x4000_0000_0000_0000_u64;
/// Bit set once PCIe FLR has completed for the previous release cycle.
pub const CTL_FLR_DONE_BIT: u64 = 0x2000_0000_0000_0000_u64;
/// Low-nibble mask storing the active mediated instance count.
pub const CTL_ACTIVE_MASK: u64 = 0x0000_0000_0000_000F_u64;
/// Maximum concurrent active instances permitted in the latch word.
pub const CTL_MAX_ACTIVE: u64 = 6;

/// Lock-free single-word latch coordinating concurrent vGSP control transitions.
pub struct AtomicVgspCtlLatch {
    state: AtomicU64,
}

impl Default for AtomicVgspCtlLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicVgspCtlLatch {
    /// Creates a clean latch with zero active instances.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Creates a clean latch under Loom model checking.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Loads the current latch word with `Acquire` ordering.
    #[must_use]
    pub fn load(&self) -> u64 {
        self.state.load(Ordering::Acquire)
    }

    /// Pure predicate: `true` iff `word` allows host rebind.
    #[must_use]
    pub const fn can_rebind_word(word: u64) -> bool {
        (word & CTL_FAULT_BIT) == 0
            && (word & CTL_RESTORE_ARMED_BIT) != 0
            && (word & CTL_FLR_DONE_BIT) != 0
            && (word & CTL_ACTIVE_MASK) == 0
    }

    /// Arms the host-restore trap bit unless already faulted.
    pub fn arm_restore(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & CTL_FAULT_BIT) != 0 {
                return false;
            }
            match self.state.compare_exchange_weak(
                cur,
                cur | CTL_RESTORE_ARMED_BIT,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(next) => cur = next,
            }
        }
    }

    /// Absorbs a fault unconditionally; never clears `CTL_FAULT_BIT`.
    pub fn trip_fault(&self) -> u64 {
        self.state.fetch_or(CTL_FAULT_BIT, Ordering::AcqRel) | CTL_FAULT_BIT
    }

    /// Attempts to register one active mediated instance.
    pub fn try_acquire_slot(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & CTL_FAULT_BIT) != 0 || (cur & CTL_RESTORE_ARMED_BIT) == 0 {
                return false;
            }
            let active = cur & CTL_ACTIVE_MASK;
            if active >= CTL_MAX_ACTIVE {
                return false;
            }
            let next_word = (cur & !(CTL_ACTIVE_MASK | CTL_FLR_DONE_BIT)) | (active + 1);
            match self.state.compare_exchange_weak(
                cur,
                next_word,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(next) => cur = next,
            }
        }
    }

    /// Releases one active mediated instance (saturating safely at 0).
    pub fn release_slot(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let active = cur & CTL_ACTIVE_MASK;
            if active == 0 {
                return false;
            }
            let next_word = (cur & !CTL_ACTIVE_MASK) | (active - 1);
            match self.state.compare_exchange_weak(
                cur,
                next_word,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(next) => cur = next,
            }
        }
    }

    /// Records PCIe FLR completion iff zero instances are active and not faulted.
    pub fn mark_flr_done(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & CTL_FAULT_BIT) != 0 || (cur & CTL_ACTIVE_MASK) != 0 {
                return false;
            }
            match self.state.compare_exchange_weak(
                cur,
                cur | CTL_FLR_DONE_BIT,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(next) => cur = next,
            }
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn latch_gates_slots_flr_and_absorbing_fault() {
        let latch = AtomicVgspCtlLatch::new();
        assert!(!latch.try_acquire_slot());
        assert!(latch.arm_restore());
        for _ in 0..CTL_MAX_ACTIVE {
            assert!(latch.try_acquire_slot());
        }
        assert!(!latch.try_acquire_slot());
        assert!(!latch.mark_flr_done());
        for _ in 0..CTL_MAX_ACTIVE {
            assert!(latch.release_slot());
        }
        assert!(!latch.release_slot());
        assert!(latch.mark_flr_done());
        assert!(AtomicVgspCtlLatch::can_rebind_word(latch.load()));
        let w = latch.trip_fault();
        assert!(!AtomicVgspCtlLatch::can_rebind_word(w));
        assert!(!latch.try_acquire_slot());
        assert!(!latch.mark_flr_done());
    }
}
