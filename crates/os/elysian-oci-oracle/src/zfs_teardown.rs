//! Lock-free ZFS ephemeral dataset zero-leak teardown-vs-reap coordinator.

#[cfg(all(loom, test))]
use loom::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

#[cfg(not(all(loom, test)))]
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

/// Lifecycle states for an ephemeral container ZFS dataset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DatasetState {
    /// Dataset is mounted and accepting active container leases.
    Active = 0,
    /// Teardown requested; no new leases accepted while existing leases drain.
    Draining = 1,
    /// Single reaper won exclusive ownership to destroy the dataset.
    Reaping = 2,
    /// Dataset destroyed and confirmed zero-leak.
    Reaped = 3,
}

/// Lock-free coordinator preventing double-reap or premature reap of leased datasets.
pub struct ZfsTeardownGuard {
    state: AtomicU8,
    active_leases: AtomicUsize,
}

impl Default for ZfsTeardownGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl ZfsTeardownGuard {
    /// Creates a new active dataset guard with zero leases (const outside `loom`).
    #[cfg(not(all(loom, test)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(DatasetState::Active as u8),
            active_leases: AtomicUsize::new(0),
        }
    }

    /// Creates a new active dataset guard under `loom`.
    #[cfg(all(loom, test))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(DatasetState::Active as u8),
            active_leases: AtomicUsize::new(0),
        }
    }

    /// Acquires a dataset lease if the dataset is still [`DatasetState::Active`].
    pub fn try_acquire_lease(&self) -> bool {
        if self.state.load(Ordering::Acquire) != DatasetState::Active as u8 {
            return false;
        }
        self.active_leases.fetch_add(1, Ordering::AcqRel);
        if self.state.load(Ordering::Acquire) != DatasetState::Active as u8 {
            self.active_leases.fetch_sub(1, Ordering::AcqRel);
            return false;
        }
        true
    }

    /// Releases a previously acquired dataset lease.
    pub fn release_lease(&self) {
        let prev = self.active_leases.fetch_sub(1, Ordering::AcqRel);
        assert!(prev > 0, "lease underflow");
    }

    /// Transitions `ACTIVE -> DRAINING`. Idempotent if already draining or later.
    pub fn begin_teardown(&self) {
        let _ = self.state.compare_exchange(
            DatasetState::Active as u8,
            DatasetState::Draining as u8,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    /// Attempts to win exclusive dataset reap once draining and `active_leases == 0`.
    ///
    /// Returns `true` for at most one caller across all concurrent threads.
    pub fn try_reap(&self) -> bool {
        if self.state.load(Ordering::Acquire) != DatasetState::Draining as u8 {
            return false;
        }
        if self.active_leases.load(Ordering::Acquire) != 0 {
            return false;
        }
        if self
            .state
            .compare_exchange(
                DatasetState::Draining as u8,
                DatasetState::Reaping as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            self.state
                .store(DatasetState::Reaped as u8, Ordering::Release);
            true
        } else {
            false
        }
    }

    /// Current dataset lifecycle state.
    #[must_use]
    pub fn state(&self) -> DatasetState {
        match self.state.load(Ordering::Acquire) {
            0 => DatasetState::Active,
            1 => DatasetState::Draining,
            2 => DatasetState::Reaping,
            _ => DatasetState::Reaped,
        }
    }

    /// Current active lease count.
    #[must_use]
    pub fn active_leases(&self) -> usize {
        self.active_leases.load(Ordering::Acquire)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn teardown_prevents_reap_while_leased_and_double_reap() {
        let g = ZfsTeardownGuard::new();
        assert!(g.try_acquire_lease());
        g.begin_teardown();
        assert!(!g.try_acquire_lease());
        assert!(!g.try_reap());
        g.release_lease();
        assert!(g.try_reap());
        assert!(!g.try_reap());
        assert_eq!(g.state(), DatasetState::Reaped);
        assert_eq!(g.active_leases(), 0);
    }
}
