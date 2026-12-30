//! Epoch-tagged push-to-talk and barge-in interruptible voice turn coordinator
//! (`DAB-721`).

#[cfg(loom)]
use loom::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(not(loom))]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// High-level observable phase of a voice turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnPhase {
    /// Waiting for user input or push-to-talk press.
    Idle,
    /// Capturing microphone frames.
    Listening,
    /// Running local inference.
    Thinking,
    /// Streaming synthesized audio to PipeWire.
    Speaking,
    /// Previous turn was interrupted via barge-in.
    Interrupted,
    /// Audio output is globally muted.
    Muted,
}

/// Pure epoch monotonicity helper extracted for exhaustive zero-`kani::assume`
/// proofs.
#[must_use]
pub const fn next_turn_epoch(current: u64) -> Option<u64> {
    current.checked_add(1)
}

/// Thread-safe push-to-talk and barge-in turn coordinator.
///
/// Every call to [`Self::begin_turn`] or [`Self::request_barge_in`] advances
/// the monotonic `epoch`, invalidating stale audio frames produced by older
/// turns so barge-in always stops prior speech cleanly.
#[derive(Debug)]
pub struct VoiceTurnCoordinator {
    epoch: AtomicU64,
    speaking: AtomicBool,
    barge_in_requested: AtomicBool,
    muted: AtomicBool,
}

impl Default for VoiceTurnCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl VoiceTurnCoordinator {
    /// Construct an idle, unmuted coordinator starting at epoch `0`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            epoch: AtomicU64::new(0),
            speaking: AtomicBool::new(false),
            barge_in_requested: AtomicBool::new(false),
            muted: AtomicBool::new(false),
        }
    }

    /// Observe the current monotonic turn epoch.
    #[must_use]
    pub fn current_epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    /// Start a new voice turn, advancing the epoch and clearing any prior
    /// barge-in latch. Returns the newly assigned turn epoch.
    #[must_use]
    pub fn begin_turn(&self) -> u64 {
        let next = self.epoch.fetch_add(1, Ordering::AcqRel) + 1;
        self.barge_in_requested.store(false, Ordering::Release);
        if !self.muted.load(Ordering::Acquire) {
            self.speaking.store(true, Ordering::Release);
        } else {
            self.speaking.store(false, Ordering::Release);
        }
        next
    }

    /// Interrupt `turn_epoch` (barge-in). Always clears `speaking`, sets
    /// `barge_in_requested`, and advances `epoch` if it still matches
    /// `turn_epoch` so in-flight audio emitters for that turn fail closed.
    pub fn request_barge_in(&self, turn_epoch: u64) -> bool {
        self.barge_in_requested.store(true, Ordering::Release);
        self.speaking.store(false, Ordering::Release);
        self.epoch
            .compare_exchange(
                turn_epoch,
                turn_epoch.saturating_add(1),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Globally mute speech output and stop any active speaking turn.
    pub fn mute(&self) {
        self.muted.store(true, Ordering::Release);
        self.speaking.store(false, Ordering::Release);
    }

    /// Clear global mute without automatically resuming prior speech.
    pub fn unmute(&self) {
        self.muted.store(false, Ordering::Release);
    }

    /// Returns `true` only when `turn_epoch` is still the active epoch, the
    /// turn is speaking, barge-in has not been requested, and audio is unmuted.
    #[must_use]
    pub fn try_emit_audio(&self, turn_epoch: u64) -> bool {
        if self.epoch.load(Ordering::Acquire) != turn_epoch {
            return false;
        }
        if self.muted.load(Ordering::Acquire)
            || self.barge_in_requested.load(Ordering::Acquire)
            || !self.speaking.load(Ordering::Acquire)
        {
            return false;
        }
        self.epoch.load(Ordering::Acquire) == turn_epoch
            && !self.muted.load(Ordering::Acquire)
            && !self.barge_in_requested.load(Ordering::Acquire)
    }

    /// Compute the current observable [`TurnPhase`].
    #[must_use]
    pub fn phase(&self) -> TurnPhase {
        if self.muted.load(Ordering::Acquire) {
            TurnPhase::Muted
        } else if self.barge_in_requested.load(Ordering::Acquire) {
            TurnPhase::Interrupted
        } else if self.speaking.load(Ordering::Acquire) {
            TurnPhase::Speaking
        } else {
            TurnPhase::Idle
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn barge_in_and_mute_invalidate_previous_epoch() {
        let coord = VoiceTurnCoordinator::new();
        let t1 = coord.begin_turn();
        assert!(coord.try_emit_audio(t1));
        assert!(coord.request_barge_in(t1));
        assert!(!coord.try_emit_audio(t1));
        assert_eq!(coord.phase(), TurnPhase::Interrupted);

        let t2 = coord.begin_turn();
        assert!(t2 > t1);
        assert!(coord.try_emit_audio(t2));
        coord.mute();
        assert!(!coord.try_emit_audio(t2));
        assert_eq!(coord.phase(), TurnPhase::Muted);
    }
}
