//! Structured error types for `elysian-sim`.

use core::fmt;

/// Result alias for `elysian-sim` operations.
pub type Result<T> = core::result::Result<T, SimError>;

/// Errors returned by netlist construction, SDF parsing, simulation, and tracing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SimError {
    /// Netlist exceeded a configured signal, gate, or flip-flop cap.
    NetlistLimitExceeded {
        /// Resource name that hit the cap.
        resource: &'static str,
        /// Hard upper bound.
        limit: usize,
    },
    /// Referenced signal ID does not exist in the netlist.
    UnknownSignal(u32),
    /// Signal or identifier failed character/length sanitization.
    InvalidIdentifier,
    /// Combinational cycle detected during topological levelization.
    CombLoop {
        /// Gate index participating in the detected cycle.
        gate_index: usize,
    },
    /// Simulation exceeded the maximum allowed delta cycles at one timestamp.
    DeltaLimitExceeded {
        /// Timestamp (in picoseconds) where oscillation stalled.
        time_ps: u64,
        /// Configured delta-cycle cap.
        limit: u32,
    },
    /// Event queue exceeded the configured pending event cap.
    EventQueueFull {
        /// Hard upper bound on queued events.
        limit: usize,
    },
    /// Simulation timestamp exceeded the configured horizon.
    TimeHorizonExceeded {
        /// Attempted timestamp in picoseconds.
        time_ps: u64,
        /// Configured horizon in picoseconds.
        max_time_ps: u64,
    },
    /// Simulation was cancelled via [`crate::SimCancelLatch`].
    Cancelled,
    /// SDF delay triplet violated `min <= typ <= max` or exceeded delay bounds.
    InvalidSdfDelay,
    /// SDF text input was malformed or exceeded parser limits.
    MalformedSdf(&'static str),
    /// Trace writer hit a hard signal, sample, or byte capacity cap.
    TraceLimitExceeded {
        /// Resource name that hit the cap.
        resource: &'static str,
        /// Hard upper bound.
        limit: usize,
    },
    /// Binary trace frame failed magic, version, bounds, or checksum checks.
    CorruptTrace(&'static str),
    /// Differential comparison between engines detected a mismatch.
    EquivalenceMismatch {
        /// Cycle index where divergence occurred.
        cycle: usize,
        /// Signal ID that diverged.
        signal: u32,
    },
    /// Invalid CLI argument or invocation.
    InvalidArgument(&'static str),
}

impl fmt::Display for SimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NetlistLimitExceeded { resource, limit } => {
                write!(f, "netlist limit exceeded for {resource} (limit={limit})")
            }
            Self::UnknownSignal(id) => write!(f, "unknown signal id {id}"),
            Self::InvalidIdentifier => write!(f, "invalid signal identifier"),
            Self::CombLoop { gate_index } => {
                write!(f, "combinational loop detected at gate {gate_index}")
            }
            Self::DeltaLimitExceeded { time_ps, limit } => {
                write!(
                    f,
                    "delta-cycle limit exceeded at {time_ps}ps (limit={limit})"
                )
            }
            Self::EventQueueFull { limit } => {
                write!(f, "event queue full (limit={limit})")
            }
            Self::TimeHorizonExceeded {
                time_ps,
                max_time_ps,
            } => {
                write!(f, "timestamp {time_ps}ps exceeds horizon {max_time_ps}ps")
            }
            Self::Cancelled => write!(f, "simulation cancelled"),
            Self::InvalidSdfDelay => write!(f, "invalid SDF delay triplet"),
            Self::MalformedSdf(msg) => write!(f, "malformed SDF: {msg}"),
            Self::TraceLimitExceeded { resource, limit } => {
                write!(f, "trace limit exceeded for {resource} (limit={limit})")
            }
            Self::CorruptTrace(msg) => write!(f, "corrupt trace frame: {msg}"),
            Self::EquivalenceMismatch { cycle, signal } => {
                write!(
                    f,
                    "engine equivalence mismatch at cycle {cycle}, signal {signal}"
                )
            }
            Self::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
        }
    }
}

impl std::error::Error for SimError {}
