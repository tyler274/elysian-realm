//! Lock-free monotonic epoch-tagged latch for incremental LSP query runs.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Bit offset of the epoch field.
pub const LSP_PHASE_SHIFT: u32 = 8;
/// Mask extracting the 8-bit phase field.
pub const LSP_PHASE_MASK: u64 = 0xff;
/// Maximum monotonic epoch value.
pub const MAX_LSP_EPOCH: u64 = 0x00ff_ffff_ffff_ffff;

/// Raw phase: idle.
pub const LSP_PHASE_IDLE: u8 = 0;
/// Raw phase: indexing workspace IR.
pub const LSP_PHASE_INDEXING: u8 = 1;
/// Raw phase: ready to serve queries.
pub const LSP_PHASE_READY: u8 = 2;
/// Raw phase: absorbing cancelled state.
pub const LSP_PHASE_CANCELLED: u8 = 3;
/// Raw phase: absorbing poisoned state.
pub const LSP_PHASE_POISONED: u8 = 4;

/// Typed LSP query run lifecycle phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum LspQueryPhase {
    /// Initial idle state.
    Idle = LSP_PHASE_IDLE,
    /// Indexing workspace modules.
    Indexing = LSP_PHASE_INDEXING,
    /// Ready for incremental queries.
    Ready = LSP_PHASE_READY,
    /// Absorbing cancelled state.
    Cancelled = LSP_PHASE_CANCELLED,
    /// Absorbing poisoned state.
    Poisoned = LSP_PHASE_POISONED,
}

impl LspQueryPhase {
    /// Parses a raw byte into a typed phase.
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            LSP_PHASE_IDLE => Some(Self::Idle),
            LSP_PHASE_INDEXING => Some(Self::Indexing),
            LSP_PHASE_READY => Some(Self::Ready),
            LSP_PHASE_CANCELLED => Some(Self::Cancelled),
            LSP_PHASE_POISONED => Some(Self::Poisoned),
            _ => None,
        }
    }

    /// Returns `true` for absorbing terminal states (`Cancelled` or `Poisoned`).
    #[must_use]
    pub const fn is_absorbing(self) -> bool {
        matches!(self, Self::Cancelled | Self::Poisoned)
    }

    /// Returns `true` when transitioning `self -> next` is valid.
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        if self.is_absorbing() {
            return false;
        }
        matches!(
            (self, next),
            (Self::Idle, Self::Indexing)
                | (Self::Indexing, Self::Ready)
                | (
                    Self::Idle | Self::Indexing | Self::Ready,
                    Self::Cancelled | Self::Poisoned
                )
        )
    }
}

/// Unpacked snapshot of [`AtomicLspQueryLatch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LspQuerySnapshot {
    /// Non-decreasing epoch counter.
    pub epoch: u64,
    /// Current phase.
    pub phase: LspQueryPhase,
}

/// Packs `(epoch, phase)` into a single `u64`.
#[must_use]
pub const fn pack_lsp_state(epoch: u64, phase: LspQueryPhase) -> u64 {
    let bounded = if epoch > MAX_LSP_EPOCH {
        MAX_LSP_EPOCH
    } else {
        epoch
    };
    (bounded << LSP_PHASE_SHIFT) | (phase as u64)
}

/// Unpacks a `u64` into an [`LspQuerySnapshot`].
#[must_use]
pub const fn unpack_lsp_state(raw: u64) -> Option<LspQuerySnapshot> {
    let epoch = raw >> LSP_PHASE_SHIFT;
    let Some(phase) = LspQueryPhase::from_u8((raw & LSP_PHASE_MASK) as u8) else {
        return None;
    };
    Some(LspQuerySnapshot { epoch, phase })
}

/// Lock-free atomic latch for incremental LSP indexing and queries.
#[derive(Debug)]
pub struct AtomicLspQueryLatch {
    word: AtomicU64,
}

impl Default for AtomicLspQueryLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicLspQueryLatch {
    /// Creates a new latch at `(0, Idle)`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(pack_lsp_state(0, LspQueryPhase::Idle)),
        }
    }

    /// Reads the current snapshot.
    #[must_use]
    pub fn load(&self) -> LspQuerySnapshot {
        unpack_lsp_state(self.word.load(Ordering::Acquire)).unwrap_or(LspQuerySnapshot {
            epoch: MAX_LSP_EPOCH,
            phase: LspQueryPhase::Poisoned,
        })
    }

    /// Attempts an atomic transition to `next`.
    pub fn try_transition(
        &self,
        next: LspQueryPhase,
    ) -> Result<LspQuerySnapshot, LspQuerySnapshot> {
        let cur_raw = self.word.load(Ordering::Acquire);
        let cur = unpack_lsp_state(cur_raw).unwrap_or(LspQuerySnapshot {
            epoch: MAX_LSP_EPOCH,
            phase: LspQueryPhase::Poisoned,
        });
        if !cur.phase.can_transition_to(next) || cur.epoch >= MAX_LSP_EPOCH {
            return Err(cur);
        }
        let target = LspQuerySnapshot {
            epoch: cur.epoch + 1,
            phase: next,
        };
        let target_raw = pack_lsp_state(target.epoch, target.phase);
        match self
            .word
            .compare_exchange(cur_raw, target_raw, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Ok(target),
            Err(obs) => Err(unpack_lsp_state(obs).unwrap_or(LspQuerySnapshot {
                epoch: MAX_LSP_EPOCH,
                phase: LspQueryPhase::Poisoned,
            })),
        }
    }
}
