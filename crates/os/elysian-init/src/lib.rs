//! Clean-room pure-safe PID 1 supervisor, zombie reaping, cgroup v2 placement,
//! `NOTIFY_SOCKET` readiness/watchdog/`FDSTORE`, `LISTEN_FDS` socket activation,
//! restart backoff/rate limits, `Condition*`/`Assert*`, and early boot mounts.

#![forbid(unsafe_code)]

pub mod activation;
pub mod early_mount;
pub mod notify;
pub mod runtime;
pub mod supervisor;

#[cfg(kani)]
mod kani_proofs;

use std::fmt;

/// Canonical PID of the init supervisor.
pub const PID1: u32 = 1;

/// Maximum number of descriptors retained in one service's `FDSTORE`.
pub const MAX_FDSTORE: usize = 64;

/// Maximum number of socket-activation descriptors passed via `LISTEN_FDS`.
pub const MAX_LISTEN_FDS: usize = 64;

/// Maximum allowed start attempts inside one rate-limit interval.
pub const MAX_RESTART_BURST: u32 = 100;

/// Default start-limit burst count before marking a unit failed.
pub const DEFAULT_START_LIMIT_BURST: u32 = 5;

/// Default start-limit sliding window duration in milliseconds.
pub const DEFAULT_START_LIMIT_INTERVAL_MS: u64 = 10_000;

/// Default initial restart backoff delay in milliseconds.
pub const DEFAULT_RESTART_DELAY_MS: u64 = 100;

/// Hard upper bound on exponential restart backoff delay in milliseconds (5 min).
pub const MAX_BACKOFF_MS: u64 = 300_000;

/// Maximum length of a sanitized `STATUS=` notification line.
pub const MAX_STATUS_BYTES: usize = 256;

/// Maximum length of an `FDNAME=` or socket-activation descriptor name.
pub const MAX_FDNAME_BYTES: usize = 64;

/// Errors returned by PID 1 supervision helpers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InitError {
    /// Unit is not registered in the supervisor table.
    UnknownUnit(String),
    /// Invalid or unsafe cgroup slice/unit path.
    InvalidCgroupPath(String),
    /// Malformed `NOTIFY_SOCKET` key-value payload.
    InvalidNotifyPayload(&'static str),
    /// Invalid descriptor name in `FDSTORE` or `LISTEN_FDNAMES`.
    InvalidFdName(String),
    /// Bounded resource capacity reached (`FDSTORE`, `LISTEN_FDS`, etc.).
    CapacityExceeded(&'static str),
    /// Invalid early boot mount target or filesystem type.
    InvalidMountEntry(String),
    /// Invalid condition or assertion expression.
    InvalidCondition(String),
}

impl fmt::Display for InitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownUnit(u) => write!(f, "unknown supervised unit: {u}"),
            Self::InvalidCgroupPath(p) => write!(f, "invalid cgroup v2 path: {p}"),
            Self::InvalidNotifyPayload(r) => write!(f, "invalid NOTIFY_SOCKET payload: {r}"),
            Self::InvalidFdName(n) => write!(f, "invalid fd name: {n}"),
            Self::CapacityExceeded(what) => write!(f, "capacity exceeded: {what}"),
            Self::InvalidMountEntry(m) => write!(f, "invalid early boot mount: {m}"),
            Self::InvalidCondition(c) => write!(f, "invalid condition expression: {c}"),
        }
    }
}

impl std::error::Error for InitError {}
