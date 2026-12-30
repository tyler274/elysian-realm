//! Single-word lock-free FPGA watchdog and PR decoupler fault latch (`DAB-1436`).
//!
//! Bit layout inside `AtomicU8`:
//! - bit 0 (`0x01`): [`WATCHDOG_ARMED`]
//! - bit 1 (`0x02`): [`WATCHDOG_DECOUPLER_OPEN`]
//! - bit 2 (`0x04`): [`WATCHDOG_ROLLBACK_PENDING`]
//! - bit 7 (`0x80`): [`WATCHDOG_FAULT_LATCHED`] (strictly absorbing once set)

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU8, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU8, Ordering};

/// Hardware watchdog timer is armed for the active bitstream trial.
pub const WATCHDOG_ARMED: u8 = 0x01;
/// Partial Reconfiguration (PR/DFX) bridge decoupler is open (isolated).
pub const WATCHDOG_DECOUPLER_OPEN: u8 = 0x02;
/// Watchdog or glitch fault triggered mandatory rollback to the golden image.
pub const WATCHDOG_ROLLBACK_PENDING: u8 = 0x04;
/// Absorbing fault latch engaged on watchdog timeout or decoupler glitch.
pub const WATCHDOG_FAULT_LATCHED: u8 = 0x80;

/// Pure scalar check deciding whether a new PR trial may be armed.
///
/// Arming is permitted only when the decoupler is open, no fault is latched,
/// no rollback is pending, and the watchdog is not already armed.
#[inline]
#[must_use]
pub const fn state_permits_pr_arm(bits: u8) -> bool {
    if (bits & (WATCHDOG_FAULT_LATCHED | WATCHDOG_ROLLBACK_PENDING | WATCHDOG_ARMED)) != 0 {
        return false;
    }
    (bits & WATCHDOG_DECOUPLER_OPEN) != 0
}

/// Lock-free atomic latch enforcing absorbing watchdog faults and mandatory
/// golden-image rollback before any subsequent PR arm.
pub struct AtomicFpgaWatchdogLatch {
    state: AtomicU8,
}

impl Default for AtomicFpgaWatchdogLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicFpgaWatchdogLatch {
    /// Creates a clean latch with bridges coupled and no armed trial (non-Loom `const`).
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(0),
        }
    }

    /// Creates a clean latch under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(0),
        }
    }

    /// Returns a snapshot of the latch byte with `Acquire` ordering.
    #[inline]
    #[must_use]
    pub fn raw(&self) -> u8 {
        self.state.load(Ordering::Acquire)
    }

    /// Returns `true` once [`WATCHDOG_FAULT_LATCHED`] is set.
    #[inline]
    #[must_use]
    pub fn is_fault_latched(&self) -> bool {
        (self.raw() & WATCHDOG_FAULT_LATCHED) != 0
    }

    /// Returns `true` if a golden-image rollback is currently required.
    #[inline]
    #[must_use]
    pub fn rollback_pending(&self) -> bool {
        (self.raw() & WATCHDOG_ROLLBACK_PENDING) != 0
    }

    /// Opens the PR/DFX bridge decoupler (isolating static logic).
    pub fn open_decoupler(&self) {
        self.state
            .fetch_or(WATCHDOG_DECOUPLER_OPEN, Ordering::AcqRel);
    }

    /// Arms a new PR watchdog trial if and only if [`state_permits_pr_arm`] holds.
    #[must_use]
    pub fn try_arm_pr_trial(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if !state_permits_pr_arm(cur) {
                return false;
            }
            let next = cur | WATCHDOG_ARMED;
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Engages the absorbing fault latch and marks golden-image rollback pending.
    pub fn trigger_watchdog_fault(&self) {
        self.state.fetch_or(
            WATCHDOG_FAULT_LATCHED | WATCHDOG_ROLLBACK_PENDING | WATCHDOG_DECOUPLER_OPEN,
            Ordering::AcqRel,
        );
    }

    /// Disarms the watchdog after a healthy image commit (blocked if faulted).
    #[must_use]
    pub fn try_commit_healthy(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & (WATCHDOG_FAULT_LATCHED | WATCHDOG_ROLLBACK_PENDING)) != 0 {
                return false;
            }
            if (cur & WATCHDOG_ARMED) == 0 {
                return false;
            }
            let next = cur & !WATCHDOG_ARMED;
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(obs) => cur = obs,
            }
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn watchdog_fault_is_absorbing_and_blocks_commit_and_rearm() {
        let latch = AtomicFpgaWatchdogLatch::new();
        assert!(!latch.try_arm_pr_trial());

        latch.open_decoupler();
        assert!(latch.try_arm_pr_trial());
        assert!(!latch.try_arm_pr_trial());
        assert!(latch.try_commit_healthy());

        assert!(latch.try_arm_pr_trial());
        latch.trigger_watchdog_fault();
        assert!(latch.is_fault_latched());
        assert!(latch.rollback_pending());
        assert!(!latch.try_commit_healthy());
        assert!(!latch.try_arm_pr_trial());
    }
}
