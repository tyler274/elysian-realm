//! Single-word lock-free absorbing latch for the HoYoverse compatibility oracle.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Absorbing fault bit; permanently blocks Mode 2 sandbox activation.
pub const ORACLE_FAULT_BIT: u64 = 0x8000_0000_0000_0000_u64;
/// Bit set once authentic `M7.15` integrity checks pass.
pub const ORACLE_INTEGRITY_OK_BIT: u64 = 0x4000_0000_0000_0000_u64;
/// Bit set once Mode 1 synthetic suite completes cleanly.
pub const ORACLE_MODE1_DONE_BIT: u64 = 0x2000_0000_0000_0000_u64;
/// Bit set once Mode 2 sandbox is armed after all preconditions pass.
pub const ORACLE_MODE2_ARMED_BIT: u64 = 0x1000_0000_0000_0000_u64;
/// Combined bitmask for all 6 Cyrene AAGL launcher profiles.
pub const ORACLE_PROFILES_MASK: u64 = 0x0000_0000_0000_003F_u64;

/// Lock-free single-word latch coordinating Mode 1, profile coverage, integrity, and Mode 2.
pub struct AtomicOracleLatch {
    state: AtomicU64,
}

impl Default for AtomicOracleLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicOracleLatch {
    /// Creates an empty latch outside Loom test builds.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Creates an empty latch under Loom model checking.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Loads the current raw latch word with `Acquire` ordering.
    #[must_use]
    pub fn load(&self) -> u64 {
        self.state.load(Ordering::Acquire)
    }

    /// Pure predicate: `true` iff `word` permits arming Mode 2.
    #[must_use]
    pub const fn can_accept_mode2_word(word: u64) -> bool {
        (word & ORACLE_FAULT_BIT) == 0
            && (word & ORACLE_INTEGRITY_OK_BIT) != 0
            && (word & ORACLE_MODE1_DONE_BIT) != 0
            && (word & ORACLE_PROFILES_MASK) == ORACLE_PROFILES_MASK
    }

    /// Absorbs a fault unconditionally; never clears `ORACLE_FAULT_BIT`.
    pub fn trip_fault(&self) -> u64 {
        self.state.fetch_or(ORACLE_FAULT_BIT, Ordering::AcqRel) | ORACLE_FAULT_BIT
    }

    /// Records authentic `M7.15` integrity pass unless faulted.
    pub fn mark_integrity_ok(&self) -> bool {
        self.set_bit_unless_faulted(ORACLE_INTEGRITY_OK_BIT)
    }

    /// Records one passing launcher profile bit (`mask_bit` must be inside `ORACLE_PROFILES_MASK`).
    pub fn record_profile(&self, mask_bit: u64) -> bool {
        if mask_bit == 0 || (mask_bit & !ORACLE_PROFILES_MASK) != 0 {
            return false;
        }
        self.set_bit_unless_faulted(mask_bit)
    }

    /// Records Mode 1 completion iff integrity is already set and not faulted.
    pub fn mark_mode1_done(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & ORACLE_FAULT_BIT) != 0 || (cur & ORACLE_INTEGRITY_OK_BIT) == 0 {
                return false;
            }
            match self.state.compare_exchange_weak(
                cur,
                cur | ORACLE_MODE1_DONE_BIT,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(next) => cur = next,
            }
        }
    }

    /// Attempts to arm Mode 2 iff all preconditions hold and not faulted.
    pub fn try_arm_mode2(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if !Self::can_accept_mode2_word(cur) {
                return false;
            }
            match self.state.compare_exchange_weak(
                cur,
                cur | ORACLE_MODE2_ARMED_BIT,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(next) => cur = next,
            }
        }
    }

    fn set_bit_unless_faulted(&self, bit: u64) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & ORACLE_FAULT_BIT) != 0 {
                return false;
            }
            match self.state.compare_exchange_weak(
                cur,
                cur | bit,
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
    fn latch_enforces_preconditions_and_absorbing_fault() {
        let l = AtomicOracleLatch::new();
        assert!(!l.mark_mode1_done());
        assert!(!l.try_arm_mode2());
        assert!(l.mark_integrity_ok());
        assert!(l.record_profile(ORACLE_PROFILES_MASK));
        assert!(l.mark_mode1_done());
        assert!(l.try_arm_mode2());
        assert!(!l.record_profile(1u64 << 10));

        let f = AtomicOracleLatch::new();
        let w = f.trip_fault();
        assert_ne!(w & ORACLE_FAULT_BIT, 0);
        assert!(!f.mark_integrity_ok());
        assert!(!f.try_arm_mode2());
    }
}
