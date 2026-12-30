//! Lock-free web-reader telemetry ledger (`#[cfg(all(test, loom))]`-aware).

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicUsize, Ordering};
#[cfg(not(all(test, loom)))]
use std::sync::atomic::{AtomicUsize, Ordering};

/// Tracks concurrent seek lookups, tooltip opens, and current chapter index.
pub struct WebReaderSessionLedger {
    seek_requests: AtomicUsize,
    tooltip_opens: AtomicUsize,
    active_chapter: AtomicUsize,
}

impl WebReaderSessionLedger {
    /// Creates an empty session ledger.
    #[must_use]
    pub fn new() -> Self {
        Self {
            seek_requests: AtomicUsize::new(0),
            tooltip_opens: AtomicUsize::new(0),
            active_chapter: AtomicUsize::new(0),
        }
    }

    /// Records one `O(log n)` Whispersync seek request.
    pub fn record_seek(&self) {
        self.seek_requests.fetch_add(1, Ordering::Relaxed);
    }

    /// Records one proof/citation tooltip open.
    pub fn record_tooltip_open(&self) {
        self.tooltip_opens.fetch_add(1, Ordering::Relaxed);
    }

    /// Updates the currently focused chapter index.
    pub fn set_active_chapter(&self, idx: usize) {
        self.active_chapter.store(idx, Ordering::Release);
    }

    /// Returns `(seek_requests, tooltip_opens, active_chapter)`.
    #[must_use]
    pub fn snapshot(&self) -> (usize, usize, usize) {
        (
            self.seek_requests.load(Ordering::Relaxed),
            self.tooltip_opens.load(Ordering::Relaxed),
            self.active_chapter.load(Ordering::Acquire),
        )
    }
}

impl Default for WebReaderSessionLedger {
    fn default() -> Self {
        Self::new()
    }
}
