//! Single-word atomic NVMe controller lifecycle state machine.
//!
//! Bit layout of the packed `u64` state word:
//! - Bits `0..=2`: [`LifecycleState`] discriminant (`STATE_MASK = 0x7`).
//! - Bit `3`: `POISON_BIT` (`0x8`): MMIO reads return `0xFFFF_FFFF` / `0xFFFF_FFFF_FFFF_FFFF`.
//! - Bit `4`: `DETACHED_ABSORBING_BIT` (`0x10`): once set by [`AtomicNvmeLifecycle::surprise_pull`],
//!   it never clears, blocking all future `enable`, `disable`, `clear_poison`, `begin_dma`, and
//!   stale-epoch DMA guest-memory writes.
//! - Bits `5..=15`: bounded in-flight DMA counter (`0..=MAX_INFLIGHT_DMA`).
//! - Bits `16..=63`: monotonic lifecycle generation/epoch (`0..=MAX_EPOCH`).

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};

use crate::controller::NvmeError;

/// Detached absorbing state after surprise hot-unplug.
pub const STATE_DETACHED: u64 = 0;
/// Controller disabled / reset state (`CC.EN = 0`, `CSTS.RDY = 0`).
pub const STATE_RESET: u64 = 1;
/// Controller enabled and ready (`CC.EN = 1`, `CSTS.RDY = 1`).
pub const STATE_READY: u64 = 2;
/// Orderly or abrupt shutdown completed (`CSTS.SHST = 2`).
pub const STATE_SHUTDOWN: u64 = 3;
/// Fatal controller fault state (`CSTS.CFS = 1`).
pub const STATE_FAULT: u64 = 4;

/// Low 3-bit state mask.
pub const STATE_MASK: u64 = 0x7;
/// MMIO poison bit (`0xFFFF_FFFF` / `0xFFFF_FFFF_FFFF_FFFF` reads).
pub const POISON_BIT: u64 = 1 << 3;
/// Absorbing detached bit set permanently by [`AtomicNvmeLifecycle::surprise_pull`].
pub const DETACHED_ABSORBING_BIT: u64 = 1 << 4;
/// Shift of the in-flight DMA counter inside the packed state word.
pub const INFLIGHT_SHIFT: u32 = 5;
/// Mask of the 11-bit in-flight DMA counter field.
pub const INFLIGHT_MASK: u64 = 0x7FF << INFLIGHT_SHIFT;
/// Maximum simultaneous in-flight DMA operations permitted.
pub const MAX_INFLIGHT_DMA: u64 = 64;
/// Shift of the 48-bit monotonic epoch field.
pub const EPOCH_SHIFT: u32 = 16;
/// Maximum epoch value (saturated on overflow, never wraps).
pub const MAX_EPOCH: u64 = (1u64 << 48) - 1;

const INITIAL_WORD: u64 = STATE_RESET;

/// Decoded controller lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleState {
    /// Absorbing post-removal detached state.
    Detached,
    /// Disabled / reset (`CC.EN = 0`, `CSTS.RDY = 0`).
    Reset,
    /// Enabled and ready for queue processing (`CC.EN = 1`, `CSTS.RDY = 1`).
    Ready,
    /// Shutdown completed (`CSTS.SHST = 2`).
    Shutdown,
    /// Fatal controller status (`CSTS.CFS = 1`).
    Fault,
}

impl LifecycleState {
    /// Converts raw low 3-bit discriminant into a [`LifecycleState`].
    #[must_use]
    pub const fn from_raw(raw: u64) -> Self {
        match raw & STATE_MASK {
            STATE_RESET => Self::Reset,
            STATE_READY => Self::Ready,
            STATE_SHUTDOWN => Self::Shutdown,
            STATE_FAULT => Self::Fault,
            _ => Self::Detached,
        }
    }

    const fn to_raw(self) -> u64 {
        match self {
            Self::Detached => STATE_DETACHED,
            Self::Reset => STATE_RESET,
            Self::Ready => STATE_READY,
            Self::Shutdown => STATE_SHUTDOWN,
            Self::Fault => STATE_FAULT,
        }
    }
}

/// Decoded snapshot of [`AtomicNvmeLifecycle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LifecycleSnapshot {
    /// Current state discriminant.
    pub state: LifecycleState,
    /// True if MMIO poison reads (`0xFFFF_FFFF` / `0xFFFF_FFFF_FFFF_FFFF`) are active.
    pub poisoned: bool,
    /// True if the absorbing `DETACHED_ABSORBING_BIT` is permanently latched.
    pub detached: bool,
    /// Current count of in-flight DMA operations.
    pub inflight: u64,
    /// Monotonic lifecycle epoch.
    pub epoch: u64,
}

impl LifecycleSnapshot {
    /// Decodes a packed `u64` state word.
    #[must_use]
    pub const fn from_word(word: u64) -> Self {
        let detached =
            (word & DETACHED_ABSORBING_BIT) != 0 || (word & STATE_MASK) == STATE_DETACHED;
        let poisoned = (word & POISON_BIT) != 0 || detached;
        let state = if detached {
            LifecycleState::Detached
        } else {
            LifecycleState::from_raw(word)
        };
        let inflight = (word & INFLIGHT_MASK) >> INFLIGHT_SHIFT;
        let epoch = word >> EPOCH_SHIFT;
        Self {
            state,
            poisoned,
            detached,
            inflight,
            epoch,
        }
    }

    /// Packs fields back into a `u64` state word (saturating `epoch` and clamping `inflight`).
    #[must_use]
    pub const fn to_word(self) -> u64 {
        let state = if self.detached {
            STATE_DETACHED
        } else {
            self.state.to_raw()
        };
        let poison = if self.poisoned || self.detached {
            POISON_BIT
        } else {
            0
        };
        let detach = if self.detached {
            DETACHED_ABSORBING_BIT
        } else {
            0
        };
        let inflight = if self.inflight > MAX_INFLIGHT_DMA {
            MAX_INFLIGHT_DMA
        } else {
            self.inflight
        };
        let epoch = if self.epoch > MAX_EPOCH {
            MAX_EPOCH
        } else {
            self.epoch
        };
        state | poison | detach | (inflight << INFLIGHT_SHIFT) | (epoch << EPOCH_SHIFT)
    }

    /// Returns `true` if a DMA guest-memory write stamped with `expected_epoch` is permitted.
    #[must_use]
    pub const fn dma_write_permitted(self, expected_epoch: u64) -> bool {
        matches!(self.state, LifecycleState::Ready)
            && !self.detached
            && !self.poisoned
            && self.inflight > 0
            && self.epoch == expected_epoch
    }
}

/// Token representing an active DMA reservation acquired via [`AtomicNvmeLifecycle::begin_dma`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmaGuard {
    epoch: u64,
}

impl DmaGuard {
    /// Returns the lifecycle epoch captured when this DMA reservation started.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }
}

/// Single-word lock-free NVMe controller lifecycle state machine.
pub struct AtomicNvmeLifecycle {
    word: AtomicU64,
}

impl Default for AtomicNvmeLifecycle {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicNvmeLifecycle {
    /// Creates a new lifecycle state word initialized to [`LifecycleState::Reset`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(INITIAL_WORD),
        }
    }

    /// Returns the decoded current snapshot with `Acquire` ordering.
    #[must_use]
    pub fn snapshot(&self) -> LifecycleSnapshot {
        LifecycleSnapshot::from_word(self.word.load(Ordering::Acquire))
    }

    /// Returns `true` when MMIO poison reads are active (including permanently after detach).
    #[must_use]
    pub fn is_poisoned(&self) -> bool {
        self.snapshot().poisoned
    }

    /// Returns `true` when the absorbing detach latch has fired.
    #[must_use]
    pub fn is_detached(&self) -> bool {
        self.snapshot().detached
    }

    /// Returns `true` once detached and all in-flight DMA reservations have drained.
    #[must_use]
    pub fn try_drain(&self) -> bool {
        let snap = self.snapshot();
        snap.detached && snap.inflight == 0
    }

    /// Transitions `RESET -> READY`, advancing the epoch.
    pub fn enable(&self) -> Result<u64, NvmeError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let snap = LifecycleSnapshot::from_word(cur);
            if snap.detached {
                return Err(NvmeError::Detached);
            }
            if snap.poisoned {
                return Err(NvmeError::Poisoned);
            }
            if snap.state != LifecycleState::Reset {
                return Err(NvmeError::InvalidState);
            }
            let next_epoch = snap.epoch.saturating_add(1).min(MAX_EPOCH);
            let next = LifecycleSnapshot {
                state: LifecycleState::Ready,
                poisoned: false,
                detached: false,
                inflight: snap.inflight,
                epoch: next_epoch,
            }
            .to_word();
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_epoch),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Transitions `READY | SHUTDOWN | FAULT -> RESET` (requires `inflight == 0`).
    pub fn disable(&self) -> Result<u64, NvmeError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let snap = LifecycleSnapshot::from_word(cur);
            if snap.detached {
                return Err(NvmeError::Detached);
            }
            if snap.inflight != 0 {
                return Err(NvmeError::DmaInFlight);
            }
            if snap.state == LifecycleState::Reset {
                return Ok(snap.epoch);
            }
            let next_epoch = snap.epoch.saturating_add(1).min(MAX_EPOCH);
            let next = LifecycleSnapshot {
                state: LifecycleState::Reset,
                poisoned: snap.poisoned,
                detached: false,
                inflight: 0,
                epoch: next_epoch,
            }
            .to_word();
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_epoch),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Transitions `READY -> SHUTDOWN`, advancing the epoch.
    pub fn shutdown(&self) -> Result<u64, NvmeError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let snap = LifecycleSnapshot::from_word(cur);
            if snap.detached {
                return Err(NvmeError::Detached);
            }
            if snap.state != LifecycleState::Ready {
                return Err(NvmeError::InvalidState);
            }
            let next_epoch = snap.epoch.saturating_add(1).min(MAX_EPOCH);
            let next = LifecycleSnapshot {
                state: LifecycleState::Shutdown,
                poisoned: snap.poisoned,
                detached: false,
                inflight: snap.inflight,
                epoch: next_epoch,
            }
            .to_word();
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_epoch),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Latches `POISON_BIT` so MMIO reads return `0xFFFF_FFFF` / `0xFFFF_FFFF_FFFF_FFFF`.
    pub fn inject_poison(&self) {
        self.word.fetch_or(POISON_BIT, Ordering::AcqRel);
    }

    /// Clears `POISON_BIT` if and only if the controller has not been permanently detached.
    pub fn clear_poison(&self) -> Result<(), NvmeError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let snap = LifecycleSnapshot::from_word(cur);
            if snap.detached {
                return Err(NvmeError::Detached);
            }
            let next = cur & !POISON_BIT;
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(()),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Latches the fatal controller status bit (`STATE_FAULT`), unless already detached.
    pub fn inject_fault(&self) -> Result<u64, NvmeError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let snap = LifecycleSnapshot::from_word(cur);
            if snap.detached {
                return Err(NvmeError::Detached);
            }
            let next_epoch = snap.epoch.saturating_add(1).min(MAX_EPOCH);
            let next = LifecycleSnapshot {
                state: LifecycleState::Fault,
                poisoned: snap.poisoned,
                detached: false,
                inflight: snap.inflight,
                epoch: next_epoch,
            }
            .to_word();
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_epoch),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently transitions to the absorbing `DETACHED` + `POISONED` state and bumps `epoch`.
    ///
    /// Returns the number of in-flight DMA reservations observed at the linearization point.
    pub fn surprise_pull(&self) -> u64 {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let snap = LifecycleSnapshot::from_word(cur);
            if snap.detached {
                return snap.inflight;
            }
            let next_epoch = snap.epoch.saturating_add(1).min(MAX_EPOCH);
            let next = LifecycleSnapshot {
                state: LifecycleState::Detached,
                poisoned: true,
                detached: true,
                inflight: snap.inflight,
                epoch: next_epoch,
            }
            .to_word();
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return snap.inflight,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Acquires an in-flight DMA reservation if `READY`, not poisoned, not detached, and below cap.
    pub fn begin_dma(&self) -> Result<DmaGuard, NvmeError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let snap = LifecycleSnapshot::from_word(cur);
            if snap.detached {
                return Err(NvmeError::Detached);
            }
            if snap.poisoned {
                return Err(NvmeError::Poisoned);
            }
            if snap.state != LifecycleState::Ready {
                return Err(NvmeError::InvalidState);
            }
            if snap.inflight >= MAX_INFLIGHT_DMA {
                return Err(NvmeError::DmaLimitExceeded);
            }
            let next = LifecycleSnapshot {
                state: snap.state,
                poisoned: false,
                detached: false,
                inflight: snap.inflight + 1,
                epoch: snap.epoch,
            }
            .to_word();
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(DmaGuard { epoch: snap.epoch }),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Checks whether a guest-memory write under `guard` is still permitted right before writing.
    #[must_use]
    pub fn is_dma_write_permitted(&self, guard: &DmaGuard) -> bool {
        self.snapshot().dma_write_permitted(guard.epoch)
    }

    /// Releases an active DMA reservation acquired by [`Self::begin_dma`].
    ///
    /// Safe to invoke after [`Self::surprise_pull`]; preserves the absorbing detached bit.
    pub fn end_dma(&self, _guard: DmaGuard) {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let snap = LifecycleSnapshot::from_word(cur);
            if snap.inflight == 0 {
                return;
            }
            let next = LifecycleSnapshot {
                state: snap.state,
                poisoned: snap.poisoned,
                detached: snap.detached,
                inflight: snap.inflight - 1,
                epoch: snap.epoch,
            }
            .to_word();
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }
}
