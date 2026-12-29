//! Single-word lock-free absorbing latch tracking oracle run state and faults.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Ready state bit (`bit 0`).
pub const ORACLE_READY_BIT: u64 = 1;
/// Absorbing fault state bit (`bit 1`).
pub const ORACLE_FAULT_BIT: u64 = 2;
/// Monotonic epoch increment (`bit 2`).
pub const ORACLE_EPOCH_STEP: u64 = 4;

/// Lock-free single-word latch with monotonic epoch counter and absorbing fault bit.
pub struct AtomicOracleLatch {
    state: AtomicU64,
}

impl Default for AtomicOracleLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicOracleLatch {
    /// Creates a new latch initialized to epoch `0`, not ready, not faulted.
    #[cfg(not(all(test, loom)))]
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Creates a new latch initialized to epoch `0`, not ready, not faulted.
    #[cfg(all(test, loom))]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Loads the current raw state word with acquire ordering.
    pub fn load(&self) -> u64 {
        self.state.load(Ordering::Acquire)
    }

    /// Marks the oracle run ready without clearing an already-latched fault.
    pub fn mark_ready(&self) -> u64 {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let next = cur | ORACLE_READY_BIT;
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Latches the absorbing fault bit.
    pub fn latch_fault(&self) -> u64 {
        self.state.fetch_or(ORACLE_FAULT_BIT, Ordering::AcqRel) | ORACLE_FAULT_BIT
    }

    /// Advances the epoch counter by one step while preserving ready and fault bits.
    pub fn advance_epoch(&self) -> u64 {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_add(ORACLE_EPOCH_STEP);
            // Keep bit alignment when saturating at u64::MAX by preserving low bits.
            let next = if next == u64::MAX { cur } else { next };
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Returns `true` if the absorbing fault bit is set in `raw`.
    pub const fn is_faulted(raw: u64) -> bool {
        (raw & ORACLE_FAULT_BIT) != 0
    }

    /// Returns `true` if the ready bit is set in `raw`.
    pub const fn is_ready(raw: u64) -> bool {
        (raw & ORACLE_READY_BIT) != 0
    }
}
