//! Pure-safe monotonic Wayland session serial, surface commit counter, and
//! absorbing disconnect latch.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

/// Concurrent monotonic serial allocator, surface commit counter, and
/// absorbing disconnect latch shared across compositor threads.
#[derive(Debug)]
pub struct WaylandSessionLatch {
    next_serial: AtomicU32,
    commits: AtomicU64,
    disconnected: AtomicBool,
}

impl WaylandSessionLatch {
    /// Construct a fresh session latch starting at serial `1`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            next_serial: AtomicU32::new(1),
            commits: AtomicU64::new(0),
            disconnected: AtomicBool::new(false),
        }
    }

    /// Allocate a monotonically advancing non-zero Wayland event serial.
    #[must_use]
    pub fn next_serial(&self) -> u32 {
        let mut prev = self.next_serial.load(Ordering::Relaxed);
        loop {
            let next = if prev == u32::MAX { 1 } else { prev + 1 };
            match self.next_serial.compare_exchange_weak(
                prev,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return prev,
                Err(actual) => prev = actual,
            }
        }
    }

    /// Record a surface commit and return the new monotonic commit counter.
    #[must_use]
    pub fn record_commit(&self) -> u64 {
        self.commits
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1)
    }

    /// Read the total recorded surface commits.
    #[must_use]
    pub fn commit_count(&self) -> u64 {
        self.commits.load(Ordering::Acquire)
    }

    /// Transition the session into its absorbing disconnected state.
    pub fn disconnect(&self) {
        self.disconnected.store(true, Ordering::Release);
    }

    /// Return `true` once [`Self::disconnect`] has been called.
    #[must_use]
    pub fn is_disconnected(&self) -> bool {
        self.disconnected.load(Ordering::Acquire)
    }
}

impl Default for WaylandSessionLatch {
    fn default() -> Self {
        Self::new()
    }
}
