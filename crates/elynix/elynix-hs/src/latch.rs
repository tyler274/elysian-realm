//! Lock-free absorbing differential-oracle progress and fault latch (`#[cfg(all(test, loom))]`).

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};
#[cfg(not(all(test, loom)))]
use std::sync::atomic::{AtomicU64, Ordering};

/// High bit set permanently once an unrecoverable oracle or bridge fault is latched.
pub const ORACLE_FAULT_BIT: u64 = 1u64 << 63;
/// Bit shift for the 31-bit mismatch count stored in bits `32..=62`.
pub const ORACLE_MISMATCH_SHIFT: u32 = 32;
/// Mask for the 31-bit mismatch count after shifting right by [`ORACLE_MISMATCH_SHIFT`].
pub const ORACLE_MISMATCH_MASK: u32 = 0x7FFF_FFFF;
/// Mask for the 32-bit verified-fixture count stored in bits `0..=31`.
pub const ORACLE_VERIFIED_MASK: u32 = 0xFFFF_FFFF;

/// Packs `(verified, mismatches, faulted)` into a single 64-bit atomic word.
#[must_use]
pub const fn pack_oracle_latch(verified: u32, mismatches: u32, faulted: bool) -> u64 {
    let f = if faulted { ORACLE_FAULT_BIT } else { 0 };
    let m = ((mismatches & ORACLE_MISMATCH_MASK) as u64) << ORACLE_MISMATCH_SHIFT;
    f | m | (verified as u64)
}

/// Unpacks a 64-bit oracle latch word into `(verified, mismatches, faulted)`.
#[must_use]
pub const fn unpack_oracle_latch(raw: u64) -> (u32, u32, bool) {
    let faulted = (raw & ORACLE_FAULT_BIT) != 0;
    let mismatches = ((raw >> ORACLE_MISMATCH_SHIFT) as u32) & ORACLE_MISMATCH_MASK;
    let verified = (raw as u32) & ORACLE_VERIFIED_MASK;
    (verified, mismatches, faulted)
}

/// Single-word lock-free latch tracking verified fixtures, mismatches, and faults.
pub struct AtomicOracleLatch {
    state: AtomicU64,
}

impl AtomicOracleLatch {
    /// Creates a new initialized latch in the non-faulted state.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new(verified: u32, mismatches: u32) -> Self {
        Self {
            state: AtomicU64::new(pack_oracle_latch(verified, mismatches, false)),
        }
    }

    /// Creates a new initialized latch in the non-faulted state (Loom mode).
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new(verified: u32, mismatches: u32) -> Self {
        Self {
            state: AtomicU64::new(pack_oracle_latch(verified, mismatches, false)),
        }
    }

    /// Saturating-increments the verified fixture counter.
    pub fn record_verified(&self) -> (u32, u32, bool) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (verified, mismatches, faulted) = unpack_oracle_latch(cur);
            let next = pack_oracle_latch(verified.saturating_add(1), mismatches, faulted);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return unpack_oracle_latch(next),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Saturating-increments the mismatch counter and latches the fault bit.
    pub fn record_mismatch(&self) -> (u32, u32, bool) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (verified, mismatches, _) = unpack_oracle_latch(cur);
            let next_mm = mismatches.saturating_add(1) & ORACLE_MISMATCH_MASK;
            let next = pack_oracle_latch(verified, next_mm, true);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return unpack_oracle_latch(next),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently latches the absorbing fault bit.
    pub fn latch_fault(&self) -> (u32, u32, bool) {
        let prev = self.state.fetch_or(ORACLE_FAULT_BIT, Ordering::AcqRel);
        unpack_oracle_latch(prev | ORACLE_FAULT_BIT)
    }

    /// Returns the current `(verified, mismatches, faulted)` snapshot.
    #[must_use]
    pub fn snapshot(&self) -> (u32, u32, bool) {
        unpack_oracle_latch(self.state.load(Ordering::Acquire))
    }

    /// Returns `true` once the absorbing fault bit has been set.
    #[must_use]
    pub fn is_faulted(&self) -> bool {
        (self.state.load(Ordering::Acquire) & ORACLE_FAULT_BIT) != 0
    }
}

impl Default for AtomicOracleLatch {
    fn default() -> Self {
        Self::new(0, 0)
    }
}
