//! Lock-free single-word debug probe session ownership latch (`DAB-1451`).
//!
//! Packs `(state: 3 bits, owner_tag: 5 bits, epoch: 56 bits)` into one
//! `AtomicU64` so concurrent attach/release/fault paths never tear.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Lifecycle state stored inside [`AtomicProbeSessionLatch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ProbeLatchState {
    /// Probe free and unowned.
    Idle = 0,
    /// Probe exclusively owned by one debug session.
    Owned = 1,
    /// Absorbing fault state (disconnect, parity error, timeout).
    Faulted = 2,
}

impl ProbeLatchState {
    const fn from_bits(bits: u8) -> Self {
        match bits & 0x7 {
            1 => Self::Owned,
            2 => Self::Faulted,
            _ => Self::Idle,
        }
    }
}

/// Errors returned by [`AtomicProbeSessionLatch`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeLatchError {
    /// Operation disallowed in current state.
    InvalidState,
    /// Caller owner tag or epoch does not match current session.
    OwnerMismatch,
    /// Monotonic epoch reached [`MAX_PROBE_EPOCH`].
    EpochExhausted,
}

/// Bitmask for the 3-bit [`ProbeLatchState`] field.
pub const PROBE_STATE_MASK: u64 = 0x7;
/// Bit shift for the 5-bit owner tag.
pub const PROBE_OWNER_SHIFT: u32 = 3;
/// Bitmask for the 5-bit owner tag.
pub const PROBE_OWNER_MASK: u64 = 0x1F;
/// Maximum valid owner tag value.
pub const MAX_PROBE_OWNER: u8 = 31;
/// Bit shift for the 56-bit monotonic epoch.
pub const PROBE_EPOCH_SHIFT: u32 = 8;
/// Maximum representable 56-bit epoch.
pub const MAX_PROBE_EPOCH: u64 = 0x00FF_FFFF_FFFF_FFFF;

/// Packs `(state, owner_tag, epoch)` into one atomic word.
#[inline]
#[must_use]
pub const fn pack_probe_word(state: ProbeLatchState, owner_tag: u8, epoch: u64) -> u64 {
    ((epoch & MAX_PROBE_EPOCH) << PROBE_EPOCH_SHIFT)
        | (((owner_tag & (PROBE_OWNER_MASK as u8)) as u64) << PROBE_OWNER_SHIFT)
        | (state as u64)
}

/// Unpacks one atomic word into `(state, owner_tag, epoch)`.
#[inline]
#[must_use]
pub const fn unpack_probe_word(word: u64) -> (ProbeLatchState, u8, u64) {
    (
        ProbeLatchState::from_bits((word & PROBE_STATE_MASK) as u8),
        ((word >> PROBE_OWNER_SHIFT) & PROBE_OWNER_MASK) as u8,
        word >> PROBE_EPOCH_SHIFT,
    )
}

/// Single-word lock-free session latch for a hardware debug probe.
pub struct AtomicProbeSessionLatch {
    word: AtomicU64,
}

impl Default for AtomicProbeSessionLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicProbeSessionLatch {
    /// Creates an `Idle` latch at epoch `0`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates an `Idle` latch at epoch `0` under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Returns a coherent `(state, owner_tag, epoch)` snapshot.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> (ProbeLatchState, u8, u64) {
        unpack_probe_word(self.word.load(Ordering::Acquire))
    }

    /// Atomically acquires exclusive ownership for `owner_tag` (`1..=MAX_PROBE_OWNER`).
    pub fn acquire(&self, owner_tag: u8) -> Result<u64, ProbeLatchError> {
        if owner_tag == 0 || owner_tag > MAX_PROBE_OWNER {
            return Err(ProbeLatchError::OwnerMismatch);
        }
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (state, _, epoch) = unpack_probe_word(cur);
            if state != ProbeLatchState::Idle {
                return Err(ProbeLatchError::InvalidState);
            }
            if epoch >= MAX_PROBE_EPOCH {
                return Err(ProbeLatchError::EpochExhausted);
            }
            let next_epoch = epoch + 1;
            let next = pack_probe_word(ProbeLatchState::Owned, owner_tag, next_epoch);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_epoch),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Releases ownership matching `(owner_tag, expected_epoch)`.
    pub fn release(&self, owner_tag: u8, expected_epoch: u64) -> Result<(), ProbeLatchError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (state, owner, epoch) = unpack_probe_word(cur);
            if state != ProbeLatchState::Owned {
                return Err(ProbeLatchError::InvalidState);
            }
            if owner != owner_tag || epoch != expected_epoch {
                return Err(ProbeLatchError::OwnerMismatch);
            }
            let next = pack_probe_word(ProbeLatchState::Idle, 0, epoch);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(()),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Absorbing fault latch: forces `Faulted` until explicit recovery.
    pub fn latch_fault(&self) -> u64 {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (_, owner, epoch) = unpack_probe_word(cur);
            let next = pack_probe_word(ProbeLatchState::Faulted, owner, epoch);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return epoch,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Recovers `Faulted -> Idle`, advancing epoch monotonically.
    pub fn recover(&self) -> Result<u64, ProbeLatchError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (state, _, epoch) = unpack_probe_word(cur);
            if state != ProbeLatchState::Faulted {
                return Err(ProbeLatchError::InvalidState);
            }
            if epoch >= MAX_PROBE_EPOCH {
                return Err(ProbeLatchError::EpochExhausted);
            }
            let next_epoch = epoch + 1;
            let next = pack_probe_word(ProbeLatchState::Idle, 0, next_epoch);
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
