//! Lock-free absorbing client handle and event-epoch latch (`#[cfg(all(test, loom))]`).

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};
#[cfg(not(all(test, loom)))]
use std::sync::atomic::{AtomicU64, Ordering};

/// High bit set permanently once an unrecoverable client fault is latched.
pub const CLIENT_FAULT_BIT: u64 = 1u64 << 63;
/// Bit shift for the 31-bit event-loop epoch stored in bits `32..=62`.
pub const CLIENT_EPOCH_SHIFT: u32 = 32;
/// Mask for the 31-bit event-loop epoch after shifting right.
pub const CLIENT_EPOCH_MASK: u32 = 0x7FFF_FFFF;
/// Mask for the 32-bit active handle count stored in bits `0..=31`.
pub const CLIENT_HANDLES_MASK: u32 = 0xFFFF_FFFF;

/// Packs `(active_handles, event_epoch, faulted)` into a single 64-bit word.
#[must_use]
pub const fn pack_client_state(active_handles: u32, event_epoch: u32, faulted: bool) -> u64 {
    let f = if faulted { CLIENT_FAULT_BIT } else { 0 };
    let e = ((event_epoch & CLIENT_EPOCH_MASK) as u64) << CLIENT_EPOCH_SHIFT;
    f | e | (active_handles as u64)
}

/// Unpacks a 64-bit client state word into `(active_handles, event_epoch, faulted)`.
#[must_use]
pub const fn unpack_client_state(raw: u64) -> (u32, u32, bool) {
    let faulted = (raw & CLIENT_FAULT_BIT) != 0;
    let event_epoch = ((raw >> CLIENT_EPOCH_SHIFT) as u32) & CLIENT_EPOCH_MASK;
    let active_handles = (raw as u32) & CLIENT_HANDLES_MASK;
    (active_handles, event_epoch, faulted)
}

/// Single-word atomic tracker for active client handles and event epochs.
pub struct AtomicClientState {
    state: AtomicU64,
}

impl AtomicClientState {
    /// Creates a new non-faulted client state tracker.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new(active_handles: u32, event_epoch: u32) -> Self {
        Self {
            state: AtomicU64::new(pack_client_state(active_handles, event_epoch, false)),
        }
    }

    /// Creates a new non-faulted client state tracker (Loom mode).
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new(active_handles: u32, event_epoch: u32) -> Self {
        Self {
            state: AtomicU64::new(pack_client_state(active_handles, event_epoch, false)),
        }
    }

    /// Saturating-increments active handles and returns the new snapshot.
    pub fn acquire_handle(&self) -> (u32, u32, bool) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (h, e, f) = unpack_client_state(cur);
            let next = pack_client_state(h.saturating_add(1), e, f);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return unpack_client_state(next),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Saturating-decrements active handles and returns the new snapshot.
    pub fn release_handle(&self) -> (u32, u32, bool) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (h, e, f) = unpack_client_state(cur);
            let next = pack_client_state(h.saturating_sub(1), e, f);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return unpack_client_state(next),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Advances the event-loop epoch while preserving handle count and fault bit.
    pub fn tick_epoch(&self) -> (u32, u32, bool) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (h, e, f) = unpack_client_state(cur);
            let next_e = e.saturating_add(1) & CLIENT_EPOCH_MASK;
            let next = pack_client_state(h, next_e, f);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return unpack_client_state(next),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently latches the absorbing fault bit.
    pub fn latch_fault(&self) -> (u32, u32, bool) {
        let prev = self.state.fetch_or(CLIENT_FAULT_BIT, Ordering::AcqRel);
        unpack_client_state(prev | CLIENT_FAULT_BIT)
    }

    /// Returns the current `(active_handles, event_epoch, faulted)` snapshot.
    #[must_use]
    pub fn snapshot(&self) -> (u32, u32, bool) {
        unpack_client_state(self.state.load(Ordering::Acquire))
    }

    /// Returns `true` once the fault bit has been permanently set.
    #[must_use]
    pub fn is_faulted(&self) -> bool {
        (self.state.load(Ordering::Acquire) & CLIENT_FAULT_BIT) != 0
    }
}

impl Default for AtomicClientState {
    fn default() -> Self {
        Self::new(0, 0)
    }
}
