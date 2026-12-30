//! Bounded atomic build-queue slot state machine verified under Loom.

#[cfg(loom)]
use loom::sync::atomic::{AtomicU8, Ordering};
#[cfg(not(loom))]
use std::sync::atomic::{AtomicU8, Ordering};

/// Lifecycle state of one derivation build slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SlotState {
    /// Ready to be claimed by exactly one builder worker.
    Ready = 0,
    /// Claimed and actively building.
    Building = 1,
    /// Build completed and output validated.
    Done = 2,
    /// Build failed closed.
    Failed = 3,
}

impl SlotState {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Ready,
            1 => Self::Building,
            2 => Self::Done,
            _ => Self::Failed,
        }
    }
}

/// Fixed-capacity atomic build queue preventing double-claim of derivation slots.
pub struct BuildQueue<const N: usize> {
    slots: [AtomicU8; N],
}

impl<const N: usize> Default for BuildQueue<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> BuildQueue<N> {
    /// Creates a new queue with all `N` slots in [`SlotState::Ready`].
    #[cfg(not(loom))]
    pub const fn new() -> Self {
        Self {
            slots: [const { AtomicU8::new(SlotState::Ready as u8) }; N],
        }
    }

    /// Creates a new queue with all `N` slots in [`SlotState::Ready`] under Loom.
    #[cfg(loom)]
    pub fn new() -> Self {
        Self {
            slots: std::array::from_fn(|_| AtomicU8::new(SlotState::Ready as u8)),
        }
    }

    /// Atomically transitions `slot` from `Ready` to `Building`.
    ///
    /// Returns `true` for the single winning worker and `false` otherwise.
    pub fn try_claim(&self, slot: usize) -> bool {
        let Some(cell) = self.slots.get(slot) else {
            return false;
        };
        cell.compare_exchange(
            SlotState::Ready as u8,
            SlotState::Building as u8,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_ok()
    }

    /// Marks a `Building` slot as `Done` (or `Failed` if `ok == false`).
    pub fn finish(&self, slot: usize, ok: bool) -> bool {
        let Some(cell) = self.slots.get(slot) else {
            return false;
        };
        let target = if ok {
            SlotState::Done as u8
        } else {
            SlotState::Failed as u8
        };
        cell.compare_exchange(
            SlotState::Building as u8,
            target,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_ok()
    }

    /// Reads the current lifecycle state of `slot`.
    pub fn state(&self, slot: usize) -> Option<SlotState> {
        self.slots
            .get(slot)
            .map(|c| SlotState::from_u8(c.load(Ordering::Acquire)))
    }
}
