//! Lock-free monotonic epoch-tagged latch for the Zed FPGA extension lifecycle.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Bit offset of the epoch field.
pub const EXT_PHASE_SHIFT: u32 = 8;
/// Mask extracting the 8-bit phase field.
pub const EXT_PHASE_MASK: u64 = 0xff;
/// Maximum monotonic epoch value.
pub const MAX_EXT_EPOCH: u64 = 0x00ff_ffff_ffff_ffff;

/// Raw phase: unloaded.
pub const EXT_PHASE_UNLOADED: u8 = 0;
/// Raw phase: sandboxed and capability-verified.
pub const EXT_PHASE_SANDBOXED: u8 = 1;
/// Raw phase: active.
pub const EXT_PHASE_ACTIVE: u8 = 2;
/// Raw phase: absorbing revoked state.
pub const EXT_PHASE_REVOKED: u8 = 3;
/// Raw phase: absorbing failed state.
pub const EXT_PHASE_FAILED: u8 = 4;

/// Typed lifecycle phase for the Zed extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ExtensionPhase {
    /// Extension not yet loaded.
    Unloaded = EXT_PHASE_UNLOADED,
    /// Manifest verified against sandbox allowlist.
    Sandboxed = EXT_PHASE_SANDBOXED,
    /// Extension actively serving requests.
    Active = EXT_PHASE_ACTIVE,
    /// Absorbing revoked state.
    Revoked = EXT_PHASE_REVOKED,
    /// Absorbing failed state.
    Failed = EXT_PHASE_FAILED,
}

impl ExtensionPhase {
    /// Parses a raw phase byte.
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            EXT_PHASE_UNLOADED => Some(Self::Unloaded),
            EXT_PHASE_SANDBOXED => Some(Self::Sandboxed),
            EXT_PHASE_ACTIVE => Some(Self::Active),
            EXT_PHASE_REVOKED => Some(Self::Revoked),
            EXT_PHASE_FAILED => Some(Self::Failed),
            _ => None,
        }
    }

    /// Returns `true` if the phase is absorbing (`Revoked` or `Failed`).
    #[must_use]
    pub const fn is_absorbing(self) -> bool {
        matches!(self, Self::Revoked | Self::Failed)
    }

    /// Returns `true` if transitioning from `self` to `next` is allowed.
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        if self.is_absorbing() {
            return false;
        }
        matches!(
            (self, next),
            (Self::Unloaded, Self::Sandboxed)
                | (Self::Sandboxed, Self::Active)
                | (
                    Self::Unloaded | Self::Sandboxed | Self::Active,
                    Self::Revoked | Self::Failed
                )
        )
    }
}

/// Unpacked latch snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtensionSnapshot {
    /// Strictly non-decreasing epoch counter.
    pub epoch: u64,
    /// Lifecycle phase.
    pub phase: ExtensionPhase,
}

/// Packs `(epoch, phase)` into one `u64`.
#[must_use]
pub const fn pack_ext_state(epoch: u64, phase: ExtensionPhase) -> u64 {
    let bounded = if epoch > MAX_EXT_EPOCH {
        MAX_EXT_EPOCH
    } else {
        epoch
    };
    (bounded << EXT_PHASE_SHIFT) | (phase as u64)
}

/// Unpacks a `u64` into an [`ExtensionSnapshot`].
#[must_use]
pub const fn unpack_ext_state(raw: u64) -> Option<ExtensionSnapshot> {
    let epoch = raw >> EXT_PHASE_SHIFT;
    let Some(phase) = ExtensionPhase::from_u8((raw & EXT_PHASE_MASK) as u8) else {
        return None;
    };
    Some(ExtensionSnapshot { epoch, phase })
}

/// Lock-free atomic latch guarding Zed extension state transitions.
#[derive(Debug)]
pub struct AtomicExtensionLatch {
    word: AtomicU64,
}

impl Default for AtomicExtensionLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicExtensionLatch {
    /// Creates a latch initialized to `(0, Unloaded)`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(pack_ext_state(0, ExtensionPhase::Unloaded)),
        }
    }

    /// Reads the current snapshot.
    #[must_use]
    pub fn load(&self) -> ExtensionSnapshot {
        unpack_ext_state(self.word.load(Ordering::Acquire)).unwrap_or(ExtensionSnapshot {
            epoch: MAX_EXT_EPOCH,
            phase: ExtensionPhase::Failed,
        })
    }

    /// Attempts an atomic transition to `next`.
    pub fn try_transition(
        &self,
        next: ExtensionPhase,
    ) -> Result<ExtensionSnapshot, ExtensionSnapshot> {
        let cur_raw = self.word.load(Ordering::Acquire);
        let cur = unpack_ext_state(cur_raw).unwrap_or(ExtensionSnapshot {
            epoch: MAX_EXT_EPOCH,
            phase: ExtensionPhase::Failed,
        });
        if !cur.phase.can_transition_to(next) || cur.epoch >= MAX_EXT_EPOCH {
            return Err(cur);
        }
        let target = ExtensionSnapshot {
            epoch: cur.epoch + 1,
            phase: next,
        };
        let target_raw = pack_ext_state(target.epoch, target.phase);
        match self
            .word
            .compare_exchange(cur_raw, target_raw, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Ok(target),
            Err(obs) => Err(unpack_ext_state(obs).unwrap_or(ExtensionSnapshot {
                epoch: MAX_EXT_EPOCH,
                phase: ExtensionPhase::Failed,
            })),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_sandbox_before_active_and_absorbing_revoke() {
        let latch = AtomicExtensionLatch::new();
        assert!(latch.try_transition(ExtensionPhase::Active).is_err());
        assert_eq!(
            latch
                .try_transition(ExtensionPhase::Sandboxed)
                .unwrap()
                .epoch,
            1
        );
        assert_eq!(
            latch.try_transition(ExtensionPhase::Revoked).unwrap().epoch,
            2
        );
        assert!(latch.try_transition(ExtensionPhase::Active).is_err());
    }
}
