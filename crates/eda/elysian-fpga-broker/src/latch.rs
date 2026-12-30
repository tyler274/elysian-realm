//! Lock-free single-word PR/DFX slot concurrency latch (`DAB-1434`).
//!
//! Packs `(state: 3 bits, epoch: 61 bits)` into one `AtomicU64` so concurrent
//! lease, preemption, and fault paths never observe torn `(state, epoch)` pairs.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Lifecycle state stored inside [`AtomicBrokerSlotLatch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BrokerLatchState {
    /// Slot idle and unleased.
    Free = 0,
    /// Slot leased and executing accelerator workload.
    Leased = 1,
    /// Exclusive PR/DFX reconfiguration in progress.
    Swapping = 2,
    /// Fail-closed faulted state pending explicit rollback.
    Faulted = 3,
}

impl BrokerLatchState {
    const fn from_bits(bits: u8) -> Self {
        match bits & 0x7 {
            1 => Self::Leased,
            2 => Self::Swapping,
            3 => Self::Faulted,
            _ => Self::Free,
        }
    }
}

/// Errors produced by [`AtomicBrokerSlotLatch`] transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrokerLatchError {
    /// Transition disallowed in current latch state.
    InvalidState,
    /// Supplied generation epoch does not match current latch epoch.
    EpochMismatch,
    /// Epoch counter reached [`MAX_BROKER_EPOCH`].
    EpochExhausted,
}

/// Bitmask covering the 3-bit [`BrokerLatchState`] field.
pub const BROKER_STATE_MASK: u64 = 0x7;
/// Bit shift locating the 61-bit monotonic epoch.
pub const BROKER_EPOCH_SHIFT: u32 = 3;
/// Maximum representable 61-bit monotonic epoch.
pub const MAX_BROKER_EPOCH: u64 = (1u64 << 61) - 1;

/// Packs `(state, epoch)` into a single atomic word.
#[inline]
#[must_use]
pub const fn pack_broker_word(state: BrokerLatchState, epoch: u64) -> u64 {
    ((epoch & MAX_BROKER_EPOCH) << BROKER_EPOCH_SHIFT) | (state as u64)
}

/// Unpacks a single atomic word into `(state, epoch)`.
#[inline]
#[must_use]
pub const fn unpack_broker_word(word: u64) -> (BrokerLatchState, u64) {
    (
        BrokerLatchState::from_bits((word & BROKER_STATE_MASK) as u8),
        word >> BROKER_EPOCH_SHIFT,
    )
}

/// Single-word lock-free concurrency latch for one brokered PR/DFX slot.
pub struct AtomicBrokerSlotLatch {
    word: AtomicU64,
}

impl Default for AtomicBrokerSlotLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicBrokerSlotLatch {
    /// Creates a `Free` latch at epoch `0`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates a `Free` latch at epoch `0` under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Returns a coherent `(state, epoch)` snapshot.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> (BrokerLatchState, u64) {
        unpack_broker_word(self.word.load(Ordering::Acquire))
    }

    /// Atomically transitions `Free -> Leased` with a fresh epoch.
    pub fn try_lease(&self) -> Result<u64, BrokerLatchError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (state, epoch) = unpack_broker_word(cur);
            if state != BrokerLatchState::Free {
                return Err(BrokerLatchError::InvalidState);
            }
            if epoch >= MAX_BROKER_EPOCH {
                return Err(BrokerLatchError::EpochExhausted);
            }
            let next_epoch = epoch + 1;
            let next = pack_broker_word(BrokerLatchState::Leased, next_epoch);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_epoch),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Atomically transitions `Free -> Swapping` for exclusive PR reconfiguration.
    pub fn try_begin_swap(&self) -> Result<u64, BrokerLatchError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (state, epoch) = unpack_broker_word(cur);
            if state != BrokerLatchState::Free {
                return Err(BrokerLatchError::InvalidState);
            }
            let next = pack_broker_word(BrokerLatchState::Swapping, epoch);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(epoch),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Releases `Leased` or `Swapping` back to `Free`, matching `expected_epoch`.
    pub fn release(&self, expected_epoch: u64) -> Result<(), BrokerLatchError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (state, epoch) = unpack_broker_word(cur);
            if epoch != expected_epoch {
                return Err(BrokerLatchError::EpochMismatch);
            }
            if !matches!(state, BrokerLatchState::Leased | BrokerLatchState::Swapping) {
                return Err(BrokerLatchError::InvalidState);
            }
            let next = pack_broker_word(BrokerLatchState::Free, epoch);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(()),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Absorbing fault latch: forces `Faulted` until explicit rollback.
    pub fn latch_fault(&self) -> u64 {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (_, epoch) = unpack_broker_word(cur);
            let next = pack_broker_word(BrokerLatchState::Faulted, epoch);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return epoch,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Rolls back `Faulted -> Free`, advancing epoch monotonically.
    pub fn rollback(&self) -> Result<u64, BrokerLatchError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (state, epoch) = unpack_broker_word(cur);
            if state != BrokerLatchState::Faulted {
                return Err(BrokerLatchError::InvalidState);
            }
            if epoch >= MAX_BROKER_EPOCH {
                return Err(BrokerLatchError::EpochExhausted);
            }
            let next_epoch = epoch + 1;
            let next = pack_broker_word(BrokerLatchState::Free, next_epoch);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_epoch),
                Err(actual) => cur = actual,
            }
        }
    }
}
