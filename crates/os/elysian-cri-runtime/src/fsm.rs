//! CRI v1 PodSandbox and Container FSMs with absorbing `Removed` teardown
//! and a lock-free 64-bit epoch-tagged [`AtomicSandboxLatch`].
//!
//! Bit layout of [`AtomicSandboxLatch`]:
//! - bits `0..3`  (`PHASE_MASK = 0x7`): [`SandboxPhase`] (`0..=4`)
//! - bits `3..64` (`EPOCH_SHIFT = 3`): monotonic 61-bit epoch counter

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::CriError;

/// Bit mask for the 3-bit [`SandboxPhase`] field.
pub const PHASE_MASK: u64 = 0x7;
/// Bit shift for the 61-bit monotonic epoch field.
pub const EPOCH_SHIFT: u64 = 3;
/// Maximum representable 61-bit epoch (`2^61 - 1`).
pub const MAX_LATCH_EPOCH: u64 = (1u64 << 61) - 1;

/// Lifecycle phase of a CRI v1 PodSandbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SandboxPhase {
    /// Slot uninitialized.
    Uninit = 0,
    /// Sandbox netns/userns/cgroups are being created.
    Creating = 1,
    /// Sandbox is running and ready to host containers.
    Ready = 2,
    /// Sandbox teardown is in progress.
    Stopping = 3,
    /// Absorbing terminal state: sandbox is permanently removed.
    Removed = 4,
}

impl SandboxPhase {
    /// Decodes a 3-bit phase tag safely.
    #[must_use]
    pub const fn from_u8(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::Uninit),
            1 => Some(Self::Creating),
            2 => Some(Self::Ready),
            3 => Some(Self::Stopping),
            4 => Some(Self::Removed),
            _ => None,
        }
    }

    /// Returns `true` iff `self -> target` is a valid CRI sandbox edge.
    #[must_use]
    pub const fn can_transition_to(self, target: Self) -> bool {
        matches!(
            (self, target),
            (Self::Uninit, Self::Creating)
                | (Self::Creating, Self::Ready | Self::Stopping)
                | (Self::Ready, Self::Stopping)
                | (Self::Stopping, Self::Removed)
        )
    }
}

/// Lifecycle phase of a CRI v1 Container.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ContainerPhase {
    /// Container created inside a `Ready` sandbox.
    Created = 0,
    /// Container actively executing.
    Running = 1,
    /// Container stopped / exited.
    Exited = 2,
    /// Absorbing terminal state: container is permanently removed.
    Removed = 3,
}

impl ContainerPhase {
    /// Decodes a 2-bit container tag safely.
    #[must_use]
    pub const fn from_u8(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::Created),
            1 => Some(Self::Running),
            2 => Some(Self::Exited),
            3 => Some(Self::Removed),
            _ => None,
        }
    }

    /// Returns `true` iff `self -> target` is a valid CRI container edge.
    #[must_use]
    pub const fn can_transition_to(self, target: Self) -> bool {
        matches!(
            (self, target),
            (Self::Created, Self::Running | Self::Removed)
                | (Self::Running, Self::Exited)
                | (Self::Exited, Self::Removed)
        )
    }
}

/// Packs `(phase, epoch)` into a single `u64`.
#[must_use]
pub const fn pack_sandbox_latch(phase: SandboxPhase, epoch: u64) -> u64 {
    ((epoch & MAX_LATCH_EPOCH) << EPOCH_SHIFT) | ((phase as u64) & PHASE_MASK)
}

/// Unpacks a raw `u64` into `(SandboxPhase, epoch)`.
#[must_use]
pub const fn unpack_sandbox_latch(raw: u64) -> Option<(SandboxPhase, u64)> {
    let phase = match SandboxPhase::from_u8((raw & PHASE_MASK) as u8) {
        Some(p) => p,
        None => return None,
    };
    let epoch = raw >> EPOCH_SHIFT;
    Some((phase, epoch))
}

/// Lock-free epoch-tagged CRI v1 PodSandbox latch.
pub struct AtomicSandboxLatch {
    word: AtomicU64,
}

impl Default for AtomicSandboxLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicSandboxLatch {
    /// Creates a new `Uninit` sandbox latch at epoch `0`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(pack_sandbox_latch(SandboxPhase::Uninit, 0)),
        }
    }

    /// Reads `(phase, epoch)` with `Acquire` ordering.
    #[must_use]
    pub fn load(&self) -> (SandboxPhase, u64) {
        unpack_sandbox_latch(self.word.load(Ordering::Acquire)).expect("valid packed sandbox latch")
    }

    /// Attempts `Uninit -> Creating`, advancing epoch by 1.
    pub fn try_begin_create(&self) -> Result<(SandboxPhase, u64), CriError> {
        self.cas_transition(SandboxPhase::Uninit, SandboxPhase::Creating)
    }

    /// Attempts `Creating -> Ready`, advancing epoch by 1.
    pub fn finish_create(&self) -> Result<(SandboxPhase, u64), CriError> {
        self.cas_transition(SandboxPhase::Creating, SandboxPhase::Ready)
    }

    /// Single-CAS loop attempting `Creating | Ready -> Stopping` so concurrent
    /// `Creating -> Ready` cannot dodge teardown.
    pub fn try_begin_stop(&self) -> Result<(SandboxPhase, u64), CriError> {
        let mut cur_raw = self.word.load(Ordering::Acquire);
        loop {
            let (cur, epoch) = unpack_sandbox_latch(cur_raw).expect("valid packed sandbox latch");
            if !cur.can_transition_to(SandboxPhase::Stopping) {
                return Err(CriError::InvalidTransition {
                    from: cur as u8,
                    to: SandboxPhase::Stopping as u8,
                });
            }
            let next_epoch = epoch.checked_add(1).filter(|&e| e <= MAX_LATCH_EPOCH);
            let Some(next_epoch) = next_epoch else {
                return Err(CriError::EpochOverflow);
            };
            let next_raw = pack_sandbox_latch(SandboxPhase::Stopping, next_epoch);
            match self.word.compare_exchange_weak(
                cur_raw,
                next_raw,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok((SandboxPhase::Stopping, next_epoch)),
                Err(obs) => cur_raw = obs,
            }
        }
    }

    /// Finalizes `Stopping -> Removed` (permanently absorbing terminal state).
    pub fn finish_remove(&self) -> Result<(SandboxPhase, u64), CriError> {
        self.cas_transition(SandboxPhase::Stopping, SandboxPhase::Removed)
    }

    fn cas_transition(
        &self,
        expected: SandboxPhase,
        target: SandboxPhase,
    ) -> Result<(SandboxPhase, u64), CriError> {
        let cur_raw = self.word.load(Ordering::Acquire);
        let (cur, epoch) = unpack_sandbox_latch(cur_raw).expect("valid packed sandbox latch");
        if cur != expected || !cur.can_transition_to(target) {
            return Err(CriError::InvalidTransition {
                from: cur as u8,
                to: target as u8,
            });
        }
        let next_epoch = epoch
            .checked_add(1)
            .filter(|&e| e <= MAX_LATCH_EPOCH)
            .ok_or(CriError::EpochOverflow)?;
        let next_raw = pack_sandbox_latch(target, next_epoch);
        match self
            .word
            .compare_exchange(cur_raw, next_raw, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Ok((target, next_epoch)),
            Err(obs) => {
                let (obs_phase, _) = unpack_sandbox_latch(obs).expect("valid packed sandbox latch");
                Err(CriError::InvalidTransition {
                    from: obs_phase as u8,
                    to: target as u8,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_and_container_lifecycle_absorbing() {
        let latch = AtomicSandboxLatch::new();
        assert_eq!(latch.try_begin_create(), Ok((SandboxPhase::Creating, 1)));
        assert_eq!(latch.finish_create(), Ok((SandboxPhase::Ready, 2)));
        assert_eq!(latch.try_begin_stop(), Ok((SandboxPhase::Stopping, 3)));
        assert_eq!(latch.finish_remove(), Ok((SandboxPhase::Removed, 4)));
        assert!(latch.try_begin_create().is_err());
        assert!(latch.try_begin_stop().is_err());
        assert!(latch.finish_remove().is_err());

        assert!(ContainerPhase::Created.can_transition_to(ContainerPhase::Running));
        assert!(ContainerPhase::Running.can_transition_to(ContainerPhase::Exited));
        assert!(ContainerPhase::Exited.can_transition_to(ContainerPhase::Removed));
        for t in 0..=3 {
            let target = ContainerPhase::from_u8(t).unwrap();
            assert!(!ContainerPhase::Removed.can_transition_to(target));
        }
    }
}
