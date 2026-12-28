//! Pure-safe `sd_event_*` refcounted event loop model.

use crate::ClientError;

/// Maximum event sources permitted inside a single [`SdEvent`] loop (`CWE-400`).
pub const MAX_EVENT_SOURCES: usize = 256;
/// `CLOCK_REALTIME` identifier matching Linux/systemd.
pub const SD_CLOCK_REALTIME: i32 = 0;
/// `CLOCK_MONOTONIC` identifier matching Linux/systemd.
pub const SD_CLOCK_MONOTONIC: i32 = 1;

/// Event source classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventSourceKind {
    /// File descriptor readiness source.
    Io {
        /// Watched file descriptor.
        fd: i32,
    },
    /// Timer deadline source (microseconds).
    Time {
        /// Clock ID.
        clock: i32,
        /// Target deadline in microseconds.
        deadline_usec: u64,
    },
    /// Deferred idle callback source.
    Defer,
}

/// One registered event source entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventSource {
    /// Unique source identifier within the loop.
    pub id: u64,
    /// Source kind and parameters.
    pub kind: EventSourceKind,
    /// Whether the source is currently enabled.
    pub enabled: bool,
}

/// Refcounted in-memory `sd_event` loop state.
#[derive(Clone, Debug)]
pub struct SdEvent {
    refs: u32,
    exit_code: Option<i32>,
    monotonic_usec: u64,
    realtime_usec: u64,
    next_id: u64,
    sources: Vec<EventSource>,
}

impl Default for SdEvent {
    fn default() -> Self {
        Self::new()
    }
}

impl SdEvent {
    /// Creates a new `sd_event` loop with refcount `1`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            refs: 1,
            exit_code: None,
            monotonic_usec: 0,
            realtime_usec: 0,
            next_id: 1,
            sources: Vec::new(),
        }
    }

    /// Increments the refcount (`sd_event_ref`).
    pub fn add_ref(&mut self) -> Result<u32, ClientError> {
        let next = self
            .refs
            .checked_add(1)
            .ok_or(ClientError::LimitExceeded("sd_event refcount overflow"))?;
        self.refs = next;
        Ok(next)
    }

    /// Decrements the refcount (`sd_event_unref`), returning `true` when reaching `0`.
    pub fn unref(&mut self) -> bool {
        self.refs = self.refs.saturating_sub(1);
        self.refs == 0
    }

    /// Registers a bounded event source inside the loop.
    pub fn add_source(&mut self, kind: EventSourceKind) -> Result<u64, ClientError> {
        if self.sources.len() >= MAX_EVENT_SOURCES {
            return Err(ClientError::LimitExceeded(
                "sd_event source count exceeds MAX_EVENT_SOURCES",
            ));
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.sources.push(EventSource {
            id,
            kind,
            enabled: true,
        });
        Ok(id)
    }

    /// Advances the synthetic monotonic and realtime clocks.
    pub fn advance_clocks(&mut self, delta_usec: u64) {
        self.monotonic_usec = self.monotonic_usec.saturating_add(delta_usec);
        self.realtime_usec = self.realtime_usec.saturating_add(delta_usec);
    }

    /// Queries the current clock timestamp in microseconds (`sd_event_now`).
    pub fn now(&self, clock: i32) -> Result<u64, ClientError> {
        match clock {
            SD_CLOCK_REALTIME => Ok(self.realtime_usec),
            SD_CLOCK_MONOTONIC => Ok(self.monotonic_usec),
            _ => Err(ClientError::InvalidInput("unsupported sd_event clock")),
        }
    }

    /// Requests loop termination with `code` (`sd_event_exit`).
    pub fn exit(&mut self, code: i32) {
        self.exit_code = Some(code);
    }

    /// Returns the recorded exit code (`sd_event_get_exit_code`).
    #[must_use]
    pub const fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }

    /// Returns the number of registered event sources.
    #[must_use]
    pub fn source_count(&self) -> usize {
        self.sources.len()
    }
}
