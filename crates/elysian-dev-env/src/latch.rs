//! Lock-free absorbing lifecycle latch for developer environment operations.
//!
//! Packs `(epoch << EPOCH_SHIFT) | fault_bit` into a single `AtomicU64`. Once
//! [`M45_FAULT_BIT`] is latched, it is strictly absorbing: no concurrent reset
//! or epoch advance can clear the fault state.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Low bit encoding an absorbing fail-closed fault latch.
pub const M45_FAULT_BIT: u64 = 1;
/// Number of low flag bits reserved below the monotonic epoch counter.
pub const M45_EPOCH_SHIFT: u32 = 1;
/// Maximum monotonic epoch representable without overflowing `u64`.
pub const M45_MAX_EPOCH: u64 = (1u64 << 63) - 1;

/// Decoded snapshot of [`AtomicDevEnvLatch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LatchSnapshot {
    /// Monotonic transition epoch.
    pub epoch: u64,
    /// Absorbing fault state flag.
    pub faulted: bool,
}

/// Lock-free absorbing latch guarding privileged L0/L1 operations.
pub struct AtomicDevEnvLatch {
    state: AtomicU64,
}

impl AtomicDevEnvLatch {
    /// Creates a new healthy latch at epoch `0`.
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Reads the current `(epoch, faulted)` snapshot with `Acquire` ordering.
    pub fn load(&self) -> LatchSnapshot {
        decode_state(self.state.load(Ordering::Acquire))
    }

    /// Attempts to advance the epoch if healthy and strictly below [`M45_MAX_EPOCH`].
    ///
    /// Returns the new snapshot on success, or `None` if already faulted or saturated.
    pub fn try_advance(&self) -> Option<LatchSnapshot> {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let snap = decode_state(cur);
            if snap.faulted || snap.epoch >= M45_MAX_EPOCH {
                return None;
            }
            let next = encode_state(snap.epoch + 1, false);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Some(decode_state(next)),
                Err(observed) => cur = observed,
            }
        }
    }

    /// Permanently latches the fault bit without regressing the epoch counter.
    pub fn latch_fault(&self) -> LatchSnapshot {
        let prev = self.state.fetch_or(M45_FAULT_BIT, Ordering::AcqRel);
        decode_state(prev | M45_FAULT_BIT)
    }
}

impl Default for AtomicDevEnvLatch {
    fn default() -> Self {
        Self::new()
    }
}

/// Encodes `(epoch, faulted)` into a packed `u64` latch word.
pub const fn encode_state(epoch: u64, faulted: bool) -> u64 {
    let clamped = if epoch > M45_MAX_EPOCH {
        M45_MAX_EPOCH
    } else {
        epoch
    };
    (clamped << M45_EPOCH_SHIFT) | if faulted { M45_FAULT_BIT } else { 0 }
}

/// Decodes a packed `u64` latch word into a [`LatchSnapshot`].
pub const fn decode_state(raw: u64) -> LatchSnapshot {
    LatchSnapshot {
        epoch: raw >> M45_EPOCH_SHIFT,
        faulted: (raw & M45_FAULT_BIT) != 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fault_is_absorbing_and_epoch_monotonic() {
        let latch = AtomicDevEnvLatch::new();
        assert_eq!(
            latch.load(),
            LatchSnapshot {
                epoch: 0,
                faulted: false
            }
        );
        let s1 = latch.try_advance().expect("first advance");
        assert_eq!(s1.epoch, 1);
        assert!(!s1.faulted);

        let f = latch.latch_fault();
        assert_eq!(f.epoch, 1);
        assert!(f.faulted);
        assert_eq!(latch.try_advance(), None);
        assert!(latch.load().faulted);
    }

    #[test]
    fn encode_decode_roundtrip_clamps_max_epoch() {
        let raw = encode_state(u64::MAX, false);
        let snap = decode_state(raw);
        assert_eq!(snap.epoch, M45_MAX_EPOCH);
        assert!(!snap.faulted);
    }
}
