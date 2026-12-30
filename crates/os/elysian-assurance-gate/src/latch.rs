//! Lock-free single-word absorbing release-gate seal latch (`DAB-414`).
//!
//! Layout inside one `AtomicU64`:
//! - `bit 0`: absorbing `sealed` bit (`1` = immutable forever)
//! - `bits 1..=2`: 2-bit [`ReleaseGateDecision`] tag (`0` = Fail, `1` = BlockedOnHardware, `2` = Pass)
//! - `bits 3..=63`: monotonic 61-bit `epoch` counter

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::domains::{GateError, ReleaseGateDecision};

/// Maximum representable 61-bit latch generation epoch.
pub const MAX_EPOCH: u64 = (1u64 << 61) - 1;

const SEALED_BIT: u64 = 1;
const DECISION_SHIFT: u32 = 1;
const DECISION_MASK: u64 = 0x3;
const EPOCH_SHIFT: u32 = 3;

/// Coherent snapshot unpacked from one atomic word load.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateLatchSnapshot {
    /// `true` once the latch has been irreversibly sealed.
    pub sealed: bool,
    /// Current release gate decision.
    pub decision: ReleaseGateDecision,
    /// Monotonic generation counter (`0..=MAX_EPOCH`).
    pub epoch: u64,
}

/// Packs `(sealed, decision, epoch)` into a single `u64` word.
#[inline]
#[must_use]
pub const fn pack_gate_latch(sealed: bool, decision: ReleaseGateDecision, epoch: u64) -> u64 {
    ((epoch & MAX_EPOCH) << EPOCH_SHIFT)
        | (((decision as u64) & DECISION_MASK) << DECISION_SHIFT)
        | (if sealed { SEALED_BIT } else { 0 })
}

/// Unpacks a single `u64` word into a [`GateLatchSnapshot`].
#[inline]
#[must_use]
pub const fn unpack_gate_latch(word: u64) -> GateLatchSnapshot {
    GateLatchSnapshot {
        sealed: (word & SEALED_BIT) != 0,
        decision: ReleaseGateDecision::from_tag(((word >> DECISION_SHIFT) & DECISION_MASK) as u8),
        epoch: word >> EPOCH_SHIFT,
    }
}

/// Single-word atomic release-gate seal latch with ABA-safe monotonic epochs.
pub struct AtomicGateLatch {
    word: AtomicU64,
}

impl Default for AtomicGateLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicGateLatch {
    /// Creates an unsealed latch defaulting fail-closed to [`ReleaseGateDecision::Fail`]
    /// at epoch `0`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates an unsealed latch under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Reads a coherent `(sealed, decision, epoch)` snapshot.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> GateLatchSnapshot {
        unpack_gate_latch(self.word.load(Ordering::Acquire))
    }

    /// Records a new tentative decision while unsealed and bumps the epoch.
    pub fn record_decision(&self, decision: ReleaseGateDecision) -> Result<u64, GateError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let snap = unpack_gate_latch(cur);
            if snap.sealed {
                return Err(GateError::LatchSealed);
            }
            if snap.epoch >= MAX_EPOCH {
                return Err(GateError::EpochMismatch);
            }
            let next_epoch = snap.epoch + 1;
            let next = pack_gate_latch(false, decision, next_epoch);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_epoch),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Irreversibly seals the latch at `expected_epoch`, freezing the current decision.
    pub fn seal(&self, expected_epoch: u64) -> Result<GateLatchSnapshot, GateError> {
        if expected_epoch >= MAX_EPOCH {
            return Err(GateError::EpochMismatch);
        }
        let cur = self.word.load(Ordering::Acquire);
        let snap = unpack_gate_latch(cur);
        if snap.sealed {
            return Err(GateError::LatchSealed);
        }
        if snap.epoch != expected_epoch {
            return Err(GateError::EpochMismatch);
        }
        let next_epoch = expected_epoch + 1;
        let next = pack_gate_latch(true, snap.decision, next_epoch);
        match self
            .word
            .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Ok(GateLatchSnapshot {
                sealed: true,
                decision: snap.decision,
                epoch: next_epoch,
            }),
            Err(obs) => {
                if unpack_gate_latch(obs).sealed {
                    Err(GateError::LatchSealed)
                } else {
                    Err(GateError::EpochMismatch)
                }
            }
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn latch_defaults_fail_and_seal_is_absorbing() {
        let latch = AtomicGateLatch::new();
        let s0 = latch.snapshot();
        assert!(!s0.sealed);
        assert_eq!(s0.decision, ReleaseGateDecision::Fail);
        assert_eq!(s0.epoch, 0);

        let ep1 = latch
            .record_decision(ReleaseGateDecision::BlockedOnHardware)
            .unwrap();
        assert_eq!(ep1, 1);
        assert_eq!(
            latch.seal(ep1 | (1u64 << 61)),
            Err(GateError::EpochMismatch)
        );
        let sealed = latch.seal(ep1).unwrap();
        assert!(sealed.sealed);
        assert_eq!(sealed.decision, ReleaseGateDecision::BlockedOnHardware);
        assert_eq!(sealed.epoch, 2);
        assert_eq!(
            latch.record_decision(ReleaseGateDecision::Pass),
            Err(GateError::LatchSealed)
        );
        assert_eq!(latch.seal(sealed.epoch), Err(GateError::LatchSealed));
    }
}
