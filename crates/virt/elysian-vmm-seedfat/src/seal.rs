//! Lock-free single-byte atomic seal guarding read-only synthesized seed disks
//! (`Open -> Sealed -> Retired`).

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU8, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU8, Ordering};

use crate::policy::SeedError;

/// Lifecycle state of an [`AtomicSeedSeal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SeedSealState {
    /// Builder may still validate and insert entries.
    Open = 0,
    /// Image is immutable and safe for concurrent read-only sector reads.
    Sealed = 1,
    /// Absorbing retired state; no further mutations or reads allowed.
    Retired = 2,
}

impl SeedSealState {
    const fn from_u8(val: u8) -> Self {
        match val {
            1 => Self::Sealed,
            2 => Self::Retired,
            _ => Self::Open,
        }
    }
}

/// Atomic state word guaranteeing write-once sealing and zero reads after retire.
pub struct AtomicSeedSeal {
    state: AtomicU8,
}

impl AtomicSeedSeal {
    /// Creates an `Open` seal.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(SeedSealState::Open as u8),
        }
    }

    /// Creates an `Open` seal under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(SeedSealState::Open as u8),
        }
    }

    /// Creates an already-`Sealed` read-only seal.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn sealed() -> Self {
        Self {
            state: AtomicU8::new(SeedSealState::Sealed as u8),
        }
    }

    /// Creates an already-`Sealed` seal under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn sealed() -> Self {
        Self {
            state: AtomicU8::new(SeedSealState::Sealed as u8),
        }
    }

    /// Loads the current [`SeedSealState`] with `Acquire` ordering.
    #[must_use]
    pub fn state(&self) -> SeedSealState {
        SeedSealState::from_u8(self.state.load(Ordering::Acquire))
    }

    /// Transitions `Open -> Sealed` exactly once.
    pub fn seal(&self) -> Result<(), SeedError> {
        self.state
            .compare_exchange(
                SeedSealState::Open as u8,
                SeedSealState::Sealed as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map(|_| ())
            .map_err(|_| SeedError::InvalidSealState)
    }

    /// Verifies that the image is currently `Sealed` for read-only access.
    pub fn check_readable(&self) -> Result<(), SeedError> {
        if self.state() == SeedSealState::Sealed {
            Ok(())
        } else {
            Err(SeedError::InvalidSealState)
        }
    }

    /// Unconditionally transitions to the absorbing [`SeedSealState::Retired`] state.
    pub fn retire(&self) {
        self.state
            .store(SeedSealState::Retired as u8, Ordering::Release);
    }
}

impl Default for AtomicSeedSeal {
    fn default() -> Self {
        Self::new()
    }
}
