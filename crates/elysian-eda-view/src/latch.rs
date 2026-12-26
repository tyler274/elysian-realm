//! Lock-free monotonic epoch-tagged latch for viewport surface lifecycle.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Bit offset of the epoch field.
pub const VIEW_PHASE_SHIFT: u32 = 8;
/// Mask extracting the 8-bit phase field.
pub const VIEW_PHASE_MASK: u64 = 0xff;
/// Maximum monotonic epoch value.
pub const MAX_VIEW_EPOCH: u64 = 0x00ff_ffff_ffff_ffff;

/// Raw phase: detached.
pub const VIEW_PHASE_DETACHED: u8 = 0;
/// Raw phase: surface mounted.
pub const VIEW_PHASE_MOUNTED: u8 = 1;
/// Raw phase: streaming frames.
pub const VIEW_PHASE_STREAMING: u8 = 2;
/// Raw phase: absorbing lost-surface state.
pub const VIEW_PHASE_LOST_SURFACE: u8 = 3;
/// Raw phase: absorbing faulted state.
pub const VIEW_PHASE_FAULTED: u8 = 4;

/// Typed viewport lifecycle phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ViewportPhase {
    /// Detached from any window surface.
    Detached = VIEW_PHASE_DETACHED,
    /// Mounted onto a render surface.
    Mounted = VIEW_PHASE_MOUNTED,
    /// Actively streaming frames.
    Streaming = VIEW_PHASE_STREAMING,
    /// Absorbing lost-surface terminal state.
    LostSurface = VIEW_PHASE_LOST_SURFACE,
    /// Absorbing faulted terminal state.
    Faulted = VIEW_PHASE_FAULTED,
}

impl ViewportPhase {
    /// Parses a raw phase byte.
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            VIEW_PHASE_DETACHED => Some(Self::Detached),
            VIEW_PHASE_MOUNTED => Some(Self::Mounted),
            VIEW_PHASE_STREAMING => Some(Self::Streaming),
            VIEW_PHASE_LOST_SURFACE => Some(Self::LostSurface),
            VIEW_PHASE_FAULTED => Some(Self::Faulted),
            _ => None,
        }
    }

    /// Returns `true` for absorbing terminal phases.
    #[must_use]
    pub const fn is_absorbing(self) -> bool {
        matches!(self, Self::LostSurface | Self::Faulted)
    }

    /// Returns `true` if `self -> next` is permitted.
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        if self.is_absorbing() {
            return false;
        }
        matches!(
            (self, next),
            (Self::Detached, Self::Mounted)
                | (Self::Mounted, Self::Streaming)
                | (
                    Self::Detached | Self::Mounted | Self::Streaming,
                    Self::LostSurface | Self::Faulted
                )
        )
    }
}

/// Unpacked latch snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewportSnapshot {
    /// Strictly non-decreasing epoch counter.
    pub epoch: u64,
    /// Current phase.
    pub phase: ViewportPhase,
}

/// Packs `(epoch, phase)` into one `u64`.
#[must_use]
pub const fn pack_view_state(epoch: u64, phase: ViewportPhase) -> u64 {
    let bounded = if epoch > MAX_VIEW_EPOCH {
        MAX_VIEW_EPOCH
    } else {
        epoch
    };
    (bounded << VIEW_PHASE_SHIFT) | (phase as u64)
}

/// Unpacks a `u64` into a [`ViewportSnapshot`].
#[must_use]
pub const fn unpack_view_state(raw: u64) -> Option<ViewportSnapshot> {
    let epoch = raw >> VIEW_PHASE_SHIFT;
    let Some(phase) = ViewportPhase::from_u8((raw & VIEW_PHASE_MASK) as u8) else {
        return None;
    };
    Some(ViewportSnapshot { epoch, phase })
}

/// Lock-free atomic latch guarding viewport surface transitions.
#[derive(Debug)]
pub struct AtomicViewportLatch {
    word: AtomicU64,
}

impl Default for AtomicViewportLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicViewportLatch {
    /// Creates a latch at `(0, Detached)`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(pack_view_state(0, ViewportPhase::Detached)),
        }
    }

    /// Reads the current snapshot.
    #[must_use]
    pub fn load(&self) -> ViewportSnapshot {
        unpack_view_state(self.word.load(Ordering::Acquire)).unwrap_or(ViewportSnapshot {
            epoch: MAX_VIEW_EPOCH,
            phase: ViewportPhase::Faulted,
        })
    }

    /// Attempts an atomic transition to `next`.
    pub fn try_transition(
        &self,
        next: ViewportPhase,
    ) -> Result<ViewportSnapshot, ViewportSnapshot> {
        let cur_raw = self.word.load(Ordering::Acquire);
        let cur = unpack_view_state(cur_raw).unwrap_or(ViewportSnapshot {
            epoch: MAX_VIEW_EPOCH,
            phase: ViewportPhase::Faulted,
        });
        if !cur.phase.can_transition_to(next) || cur.epoch >= MAX_VIEW_EPOCH {
            return Err(cur);
        }
        let target = ViewportSnapshot {
            epoch: cur.epoch + 1,
            phase: next,
        };
        let target_raw = pack_view_state(target.epoch, target.phase);
        match self
            .word
            .compare_exchange(cur_raw, target_raw, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Ok(target),
            Err(obs) => Err(unpack_view_state(obs).unwrap_or(ViewportSnapshot {
                epoch: MAX_VIEW_EPOCH,
                phase: ViewportPhase::Faulted,
            })),
        }
    }
}
