//! Clean-room pure-safe Rust APIs for `sd_notify`, `sd_listen_fds`,
//! `sd_journal_*`, `sd_bus_*`, `sd_login_*`, and `sd_event_*` (`DAB-2004`,
//! Milestone M47.4).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::fmt;

pub mod bus;
pub mod event;
pub mod journal;
pub mod latch;
pub mod listen;
pub mod login;
pub mod notify;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use bus::{
    BusMessage, MAX_BUS_MSG_BYTES, MAX_BUS_NAME_LEN, MAX_BUS_QUEUE, SdBus, is_valid_bus_name,
    is_valid_interface, is_valid_member, is_valid_object_path,
};
pub use event::{
    EventSource, EventSourceKind, MAX_EVENT_SOURCES, SD_CLOCK_MONOTONIC, SD_CLOCK_REALTIME, SdEvent,
};
pub use journal::{
    JournalClient, JournalEntry, JournalPriority, MAX_JOURNAL_ENTRIES, MAX_JOURNAL_FIELD_BYTES,
    MAX_JOURNAL_FIELDS, is_valid_journal_key,
};
pub use latch::{
    AtomicClientState, CLIENT_EPOCH_MASK, CLIENT_EPOCH_SHIFT, CLIENT_FAULT_BIT,
    CLIENT_HANDLES_MASK, pack_client_state, unpack_client_state,
};
pub use listen::{
    ListenFdEntry, ListenFdKind, MAX_LISTEN_FDS, SD_LISTEN_FDS_START, is_fd_kind, parse_listen_env,
};
pub use login::{LoginSnapshot, MAX_SEATS, MAX_SESSIONS, SeatInfo, SessionInfo};
pub use notify::{MAX_NOTIFY_BYTES, NotifyClient, NotifyMessage, parse_notify_state};

/// Structured error returned by `elysian-systemd-client` operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientError {
    /// Input syntax, encoding, or invariant violation.
    InvalidInput(&'static str),
    /// Configured resource limit or counter ceiling reached (`CWE-400`).
    LimitExceeded(&'static str),
    /// Operation attempted on a closed or dropped handle.
    Closed(&'static str),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(m) => write!(f, "invalid input: {m}"),
            Self::LimitExceeded(m) => write!(f, "limit exceeded: {m}"),
            Self::Closed(m) => write!(f, "handle closed: {m}"),
        }
    }
}

impl std::error::Error for ClientError {}
