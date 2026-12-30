//! Lock-free atomic kill-switch and voice-interrupt preemption fence.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::GuardrailError;

/// Observed snapshot of [`KillSwitch`] state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KillSwitchState {
    /// Whether the permanent kill switch latch is tripped.
    pub killed: bool,
    /// Monotonically increasing voice-interrupt epoch.
    pub interrupt_epoch: u64,
}

/// Concurrent kill-switch and voice-interrupt preemption fence.
///
/// Once [`KillSwitch::trip`] is called, `killed` remains permanently `true`
/// (monotonic absorbing latch). [`KillSwitch::voice_interrupt`] advances the
/// epoch counter so in-flight plans observe preemption and abort cleanly.
pub struct KillSwitch {
    killed: AtomicBool,
    interrupt_epoch: AtomicU64,
}

impl Default for KillSwitch {
    fn default() -> Self {
        Self::new()
    }
}

impl KillSwitch {
    /// Creates an armed, non-tripped kill switch at epoch `0`.
    pub fn new() -> Self {
        Self {
            killed: AtomicBool::new(false),
            interrupt_epoch: AtomicU64::new(0),
        }
    }

    /// Permanently engages the kill switch latch (`Release` publication).
    pub fn trip(&self) {
        self.killed.store(true, Ordering::Release);
    }

    /// Advances the voice-interrupt epoch (`AcqRel`), returning the new epoch.
    pub fn voice_interrupt(&self) -> u64 {
        self.interrupt_epoch.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Returns the current [`KillSwitchState`] snapshot (`Acquire` observation).
    pub fn snapshot(&self) -> KillSwitchState {
        KillSwitchState {
            killed: self.killed.load(Ordering::Acquire),
            interrupt_epoch: self.interrupt_epoch.load(Ordering::Acquire),
        }
    }

    /// Checks whether work started at `expected_epoch` may still proceed.
    pub fn check_fence(&self, expected_epoch: u64) -> Result<(), GuardrailError> {
        if self.killed.load(Ordering::Acquire) {
            return Err(GuardrailError::KillSwitchEngaged);
        }
        let observed = self.interrupt_epoch.load(Ordering::Acquire);
        if observed != expected_epoch {
            return Err(GuardrailError::VoiceInterrupted {
                expected: expected_epoch,
                observed,
            });
        }
        Ok(())
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn kill_switch_latch_and_voice_interrupt_fence() {
        let ks = KillSwitch::new();
        let e0 = ks.snapshot().interrupt_epoch;
        assert_eq!(e0, 0);
        assert_eq!(ks.check_fence(e0), Ok(()));

        let e1 = ks.voice_interrupt();
        assert_eq!(e1, 1);
        assert_eq!(
            ks.check_fence(e0),
            Err(GuardrailError::VoiceInterrupted {
                expected: 0,
                observed: 1
            })
        );
        assert_eq!(ks.check_fence(e1), Ok(()));

        ks.trip();
        assert!(ks.snapshot().killed);
        assert_eq!(ks.check_fence(e1), Err(GuardrailError::KillSwitchEngaged));
        let e2 = ks.voice_interrupt();
        assert_eq!(e2, 2);
        assert_eq!(ks.check_fence(e2), Err(GuardrailError::KillSwitchEngaged));
    }
}
