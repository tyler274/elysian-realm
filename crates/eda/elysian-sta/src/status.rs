//! Lock-free single-word monotonic STA job state latch.
//!
//! Packs `(epoch: 56 bits, phase: 8 bits)` into a single `AtomicU64`.
//! `Rejected` and `Failed` are absorbing terminal states that prevent any
//! subsequent transition from marking an unverified or failed STA run as
//! `Verified`.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Bit offset of the epoch field within the packed `u64`.
pub const STA_PHASE_SHIFT: u32 = 8;
/// Mask extracting the 8-bit phase field.
pub const STA_PHASE_MASK: u64 = 0xff;
/// Maximum encodable monotonic epoch (`(1 << 56) - 1`).
pub const MAX_STA_EPOCH: u64 = 0x00ff_ffff_ffff_ffff;

/// Raw phase encoding: idle.
pub const STA_PHASE_IDLE: u8 = 0;
/// Raw phase encoding: parsing `SDC`/`XDC`.
pub const STA_PHASE_PARSING: u8 = 1;
/// Raw phase encoding: executing MCMM timing propagation.
pub const STA_PHASE_ANALYZING: u8 = 2;
/// Raw phase encoding: executing CPU verification gate.
pub const STA_PHASE_VERIFYING: u8 = 3;
/// Raw phase encoding: verified clean.
pub const STA_PHASE_VERIFIED: u8 = 4;
/// Raw phase encoding: absorbing rejection (mismatch/invalid constraint).
pub const STA_PHASE_REJECTED: u8 = 5;
/// Raw phase encoding: absorbing execution failure.
pub const STA_PHASE_FAILED: u8 = 6;

/// Typed STA job lifecycle phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StaJobPhase {
    /// Initial idle state.
    Idle = STA_PHASE_IDLE,
    /// Parsing constraints.
    Parsing = STA_PHASE_PARSING,
    /// Running timing propagation.
    Analyzing = STA_PHASE_ANALYZING,
    /// Running fail-closed CPU verification.
    Verifying = STA_PHASE_VERIFYING,
    /// Completed and CPU-verified.
    Verified = STA_PHASE_VERIFIED,
    /// Absorbing rejected state.
    Rejected = STA_PHASE_REJECTED,
    /// Absorbing failed state.
    Failed = STA_PHASE_FAILED,
}

impl StaJobPhase {
    /// Converts a raw byte into a typed phase, returning `None` for invalid values.
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            STA_PHASE_IDLE => Some(Self::Idle),
            STA_PHASE_PARSING => Some(Self::Parsing),
            STA_PHASE_ANALYZING => Some(Self::Analyzing),
            STA_PHASE_VERIFYING => Some(Self::Verifying),
            STA_PHASE_VERIFIED => Some(Self::Verified),
            STA_PHASE_REJECTED => Some(Self::Rejected),
            STA_PHASE_FAILED => Some(Self::Failed),
            _ => None,
        }
    }

    /// Returns `true` if the phase is absorbing (`Rejected` or `Failed`).
    #[must_use]
    pub const fn is_absorbing(self) -> bool {
        matches!(self, Self::Rejected | Self::Failed)
    }

    /// Returns `true` if transitioning from `self` to `next` is permitted.
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        if self.is_absorbing() {
            return false;
        }
        matches!(
            (self, next),
            (Self::Idle, Self::Parsing)
                | (Self::Parsing, Self::Analyzing)
                | (Self::Analyzing, Self::Verifying)
                | (Self::Verifying, Self::Verified)
                | (
                    Self::Idle | Self::Parsing | Self::Analyzing | Self::Verifying | Self::Verified,
                    Self::Rejected | Self::Failed
                )
        )
    }
}

/// Unpacked snapshot of an [`AtomicStaJobState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaJobSnapshot {
    /// Strictly non-decreasing epoch counter.
    pub epoch: u64,
    /// Lifecycle phase.
    pub phase: StaJobPhase,
}

/// Packs `(epoch, phase)` into a single `u64`.
#[must_use]
pub const fn pack_sta_state(epoch: u64, phase: StaJobPhase) -> u64 {
    let bounded_epoch = if epoch > MAX_STA_EPOCH {
        MAX_STA_EPOCH
    } else {
        epoch
    };
    (bounded_epoch << STA_PHASE_SHIFT) | (phase as u64)
}

/// Unpacks a `u64` into `(epoch, phase)`.
#[must_use]
pub const fn unpack_sta_state(raw: u64) -> Option<StaJobSnapshot> {
    let epoch = raw >> STA_PHASE_SHIFT;
    let phase_raw = (raw & STA_PHASE_MASK) as u8;
    let Some(phase) = StaJobPhase::from_u8(phase_raw) else {
        return None;
    };
    Some(StaJobSnapshot { epoch, phase })
}

/// Lock-free monotonic atomic latch for STA job execution.
#[derive(Debug)]
pub struct AtomicStaJobState {
    word: AtomicU64,
}

impl Default for AtomicStaJobState {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicStaJobState {
    /// Creates a new latch initialized at `(epoch = 0, phase = Idle)`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(pack_sta_state(0, StaJobPhase::Idle)),
        }
    }

    /// Reads the current unpacked snapshot.
    #[must_use]
    pub fn load(&self) -> StaJobSnapshot {
        let raw = self.word.load(Ordering::Acquire);
        unpack_sta_state(raw).unwrap_or(StaJobSnapshot {
            epoch: MAX_STA_EPOCH,
            phase: StaJobPhase::Failed,
        })
    }

    /// Attempts a single atomic transition to `next`.
    ///
    /// Returns `Ok(new_snapshot)` iff the transition was allowed and this caller
    /// won the CAS race; returns `Err(observed_snapshot)` otherwise.
    pub fn try_transition(&self, next: StaJobPhase) -> Result<StaJobSnapshot, StaJobSnapshot> {
        let cur_raw = self.word.load(Ordering::Acquire);
        let cur = unpack_sta_state(cur_raw).unwrap_or(StaJobSnapshot {
            epoch: MAX_STA_EPOCH,
            phase: StaJobPhase::Failed,
        });
        if !cur.phase.can_transition_to(next) || cur.epoch >= MAX_STA_EPOCH {
            return Err(cur);
        }
        let target = StaJobSnapshot {
            epoch: cur.epoch + 1,
            phase: next,
        };
        let target_raw = pack_sta_state(target.epoch, target.phase);
        match self
            .word
            .compare_exchange(cur_raw, target_raw, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Ok(target),
            Err(observed_raw) => Err(unpack_sta_state(observed_raw).unwrap_or(StaJobSnapshot {
                epoch: MAX_STA_EPOCH,
                phase: StaJobPhase::Failed,
            })),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_monotonic_lifecycle_and_absorbing_states() {
        let latch = AtomicStaJobState::new();
        assert_eq!(latch.load().phase, StaJobPhase::Idle);
        assert!(latch.try_transition(StaJobPhase::Verified).is_err());
        assert_eq!(latch.try_transition(StaJobPhase::Parsing).unwrap().epoch, 1);
        assert_eq!(
            latch.try_transition(StaJobPhase::Analyzing).unwrap().epoch,
            2
        );
        assert_eq!(
            latch.try_transition(StaJobPhase::Rejected).unwrap().epoch,
            3
        );
        assert!(latch.try_transition(StaJobPhase::Verifying).is_err());
        assert!(latch.try_transition(StaJobPhase::Verified).is_err());
        assert!(latch.try_transition(StaJobPhase::Failed).is_err());
    }
}
