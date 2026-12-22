//! Lock-free TLS/once-initialization state machine with `cfg(loom)` support.

#[cfg(all(loom, test))]
use loom::sync::atomic::{AtomicU8, AtomicU64, Ordering};

#[cfg(not(all(loom, test)))]
use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};

/// Lifecycle state of a lock-free TLS once-initialization slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum OnceState {
    /// Not yet claimed by any thread.
    Uninit = 0,
    /// Exactly one thread won the initialization CAS.
    Initializing = 1,
    /// Initialization completed and value is published via `Release`.
    Ready = 2,
}

/// Lock-free single-winner TLS once-init coordinator.
pub struct TlsOnceInit {
    state: AtomicU8,
    value: AtomicU64,
}

impl Default for TlsOnceInit {
    fn default() -> Self {
        Self::new()
    }
}

impl TlsOnceInit {
    /// Creates an uninitialized slot (available as `const fn` outside `loom`).
    #[cfg(not(all(loom, test)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(OnceState::Uninit as u8),
            value: AtomicU64::new(0),
        }
    }

    /// Creates an uninitialized slot under `loom`.
    #[cfg(all(loom, test))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(OnceState::Uninit as u8),
            value: AtomicU64::new(0),
        }
    }

    /// Attempts to claim initialization, publish `init_val`, and return
    /// `(observed_value, won_init)`.
    ///
    /// Exactly one concurrent caller can observe `won_init == true`. Callers
    /// that observe `Initializing` receive `None` so callers can spin/yield
    /// without blocking inside `no_std`.
    pub fn try_init_or_get(&self, init_val: u64) -> Option<(u64, bool)> {
        match self.state.load(Ordering::Acquire) {
            2 => Some((self.value.load(Ordering::Acquire), false)),
            0 => {
                if self
                    .state
                    .compare_exchange(
                        OnceState::Uninit as u8,
                        OnceState::Initializing as u8,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    self.value.store(init_val, Ordering::Release);
                    self.state.store(OnceState::Ready as u8, Ordering::Release);
                    Some((init_val, true))
                } else {
                    match self.state.load(Ordering::Acquire) {
                        2 => Some((self.value.load(Ordering::Acquire), false)),
                        _ => None,
                    }
                }
            }
            _ => None,
        }
    }

    /// Returns the published value once [`OnceState::Ready`] is observed.
    #[must_use]
    pub fn get(&self) -> Option<u64> {
        if self.state.load(Ordering::Acquire) == OnceState::Ready as u8 {
            Some(self.value.load(Ordering::Acquire))
        } else {
            None
        }
    }

    /// Returns the current lifecycle state.
    #[must_use]
    pub fn state(&self) -> OnceState {
        match self.state.load(Ordering::Acquire) {
            0 => OnceState::Uninit,
            1 => OnceState::Initializing,
            _ => OnceState::Ready,
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn tls_once_single_winner_and_visibility() {
        let once = TlsOnceInit::new();
        assert_eq!(once.state(), OnceState::Uninit);
        assert_eq!(once.get(), None);
        assert_eq!(once.try_init_or_get(0xCAFE_BABE), Some((0xCAFE_BABE, true)));
        assert_eq!(once.state(), OnceState::Ready);
        assert_eq!(
            once.try_init_or_get(0xDEAD_BEEF),
            Some((0xCAFE_BABE, false))
        );
        assert_eq!(once.get(), Some(0xCAFE_BABE));
    }
}
