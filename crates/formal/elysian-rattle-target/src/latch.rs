//! Single-word lock-free absorbing [`AtomicRattleTargetLatch`].
//!
//! Bit layout of the packed `u64`:
//! - bit `63`: absorbing `fault` flag (once set, can never clear)
//! - bits `62..=32`: monotonic verification `epoch` (`31` bits)
//! - bits `31..=0`: `verified_count` (`32` bits)

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::RattleTargetError;

/// Absorbing fault bit (MSB).
pub const RATTLE_FAULT_BIT: u64 = 1u64 << 63;
/// Shift for the 31-bit verification epoch field.
pub const RATTLE_EPOCH_SHIFT: u32 = 32;
/// Mask for the unshifted 31-bit verification epoch field.
pub const RATTLE_EPOCH_MASK: u64 = 0x7FFF_FFFF;
/// Mask for the 32-bit verified verdict count field.
pub const RATTLE_VERIFIED_MASK: u64 = 0xFFFF_FFFF;
/// Maximum legal epoch value (`2^31 - 1`).
pub const MAX_RATTLE_EPOCH: u32 = 0x7FFF_FFFF;
/// Maximum legal verified verdict count (`2^32 - 1`).
pub const MAX_RATTLE_VERIFIED: u32 = u32::MAX;

/// Packs `(faulted, epoch, verified_count)` into a single `u64`.
#[must_use]
pub const fn pack_rattle_latch(faulted: bool, epoch: u32, verified_count: u32) -> u64 {
    let fault = if faulted { RATTLE_FAULT_BIT } else { 0 };
    let e = (epoch as u64 & RATTLE_EPOCH_MASK) << RATTLE_EPOCH_SHIFT;
    let v = verified_count as u64 & RATTLE_VERIFIED_MASK;
    fault | e | v
}

/// Unpacks a raw latch word into `(faulted, epoch, verified_count)`.
#[must_use]
pub const fn unpack_rattle_latch(raw: u64) -> (bool, u32, u32) {
    let faulted = (raw & RATTLE_FAULT_BIT) != 0;
    let epoch = ((raw >> RATTLE_EPOCH_SHIFT) & RATTLE_EPOCH_MASK) as u32;
    let verified_count = (raw & RATTLE_VERIFIED_MASK) as u32;
    (faulted, epoch, verified_count)
}

/// Lock-free single-word absorbing latch coordinating Rattle target verification.
#[derive(Debug)]
pub struct AtomicRattleTargetLatch {
    state: AtomicU64,
}

impl Default for AtomicRattleTargetLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicRattleTargetLatch {
    /// Creates a clean latch at `(faulted = false, epoch = 0, verified_count = 0)`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Creates a clean latch at `(faulted = false, epoch = 0, verified_count = 0)`.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Reads `(faulted, epoch, verified_count)` with acquire ordering.
    #[must_use]
    pub fn snapshot(&self) -> (bool, u32, u32) {
        unpack_rattle_latch(self.state.load(Ordering::Acquire))
    }

    /// Returns `true` if the absorbing fault bit is latched.
    #[must_use]
    pub fn is_faulted(&self) -> bool {
        (self.state.load(Ordering::Acquire) & RATTLE_FAULT_BIT) != 0
    }

    /// Permanently latches the fault bit while preserving `epoch` and `verified_count`.
    pub fn fault(&self) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & RATTLE_FAULT_BIT) != 0 {
                return;
            }
            let next = cur | RATTLE_FAULT_BIT;
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Advances the verification epoch by one unless faulted or saturated.
    pub fn begin_epoch(&self) -> Result<u32, RattleTargetError> {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (faulted, epoch, verified) = unpack_rattle_latch(cur);
            if faulted {
                return Err(RattleTargetError::Faulted);
            }
            let Some(next_epoch) = epoch.checked_add(1).filter(|&e| e <= MAX_RATTLE_EPOCH) else {
                self.fault();
                return Err(RattleTargetError::Faulted);
            };
            let next = pack_rattle_latch(false, next_epoch, verified);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_epoch),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Increments the verified verdict count by one unless faulted or saturated.
    pub fn record_verdict(&self) -> Result<u32, RattleTargetError> {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (faulted, epoch, verified) = unpack_rattle_latch(cur);
            if faulted {
                return Err(RattleTargetError::Faulted);
            }
            let Some(next_verified) = verified.checked_add(1) else {
                self.fault();
                return Err(RattleTargetError::Faulted);
            };
            let next = pack_rattle_latch(false, epoch, next_verified);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_verified),
                Err(obs) => cur = obs,
            }
        }
    }
}
