//! Clean-room pure-safe unit parser, drop-in merger, specifier expander,
//! cycle-free DAG transaction solver, and unit/job state machines.

#![forbid(unsafe_code)]

pub mod dag;
pub mod parser;
pub mod specifier;
pub mod state;

#[cfg(kani)]
mod kani_proofs;

use std::fmt;

/// Maximum byte size of a single unit file.
pub const MAX_UNIT_FILE_BYTES: usize = 65_536;

/// Maximum number of lines parsed from a single unit file.
pub const MAX_UNIT_LINES: usize = 2_048;

/// Maximum number of drop-in `.conf` files merged for one unit.
pub const MAX_DROPIN_FILES: usize = 64;

/// Maximum total byte size across all drop-in files merged for one unit.
pub const MAX_DROPIN_TOTAL_BYTES: usize = 131_072;

/// Maximum number of units admitted into one transaction solver graph.
pub const MAX_UNITS: usize = 1_024;

/// Maximum byte length of a unit name (including suffix).
pub const MAX_UNIT_NAME_BYTES: usize = 255;

/// Maximum byte length returned by `%` specifier expansion.
pub const MAX_SPECIFIER_OUTPUT_BYTES: usize = 4_096;

/// Supported unit types.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum UnitKind {
    /// Managed process lifecycle (`.service`).
    Service,
    /// Socket activation descriptor (`.socket`).
    Socket,
    /// Synchronization milestone (`.target`).
    Target,
    /// Filesystem mount point (`.mount`).
    Mount,
    /// Swap device or file (`.swap`).
    Swap,
    /// Monotonic or wall-clock trigger (`.timer`).
    Timer,
    /// Filesystem watch trigger (`.path`).
    Path,
    /// Resource-control slice (`.slice`).
    Slice,
    /// Externally launched process scope (`.scope`).
    Scope,
}

impl UnitKind {
    /// All nine supported unit kinds.
    pub const ALL: [Self; 9] = [
        Self::Service,
        Self::Socket,
        Self::Target,
        Self::Mount,
        Self::Swap,
        Self::Timer,
        Self::Path,
        Self::Slice,
        Self::Scope,
    ];

    /// Canonical filename suffix including the leading dot.
    #[must_use]
    pub const fn suffix(self) -> &'static str {
        match self {
            Self::Service => ".service",
            Self::Socket => ".socket",
            Self::Target => ".target",
            Self::Mount => ".mount",
            Self::Swap => ".swap",
            Self::Timer => ".timer",
            Self::Path => ".path",
            Self::Slice => ".slice",
            Self::Scope => ".scope",
        }
    }

    /// Infer the [`UnitKind`] from a unit filename suffix.
    #[must_use]
    pub fn from_unit_name(name: &str) -> Option<Self> {
        let bytes = name.as_bytes();
        let dot = bytes.iter().rposition(|&b| b == b'.')?;
        match &bytes[dot + 1..] {
            b"service" => Some(Self::Service),
            b"socket" => Some(Self::Socket),
            b"target" => Some(Self::Target),
            b"mount" => Some(Self::Mount),
            b"swap" => Some(Self::Swap),
            b"timer" => Some(Self::Timer),
            b"path" => Some(Self::Path),
            b"slice" => Some(Self::Slice),
            b"scope" => Some(Self::Scope),
            _ => None,
        }
    }
}

/// Errors returned by unit parsing, drop-in merging, specifier expansion,
/// transaction solving, and state transitions.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UnitError {
    /// Unit name is empty, too long, contains illegal chars, or lacks a valid suffix.
    InvalidUnitName(String),
    /// Drop-in filename is invalid, contains traversal, or lacks `.conf`.
    InvalidDropInName(String),
    /// Unit file or drop-in payload exceeds a byte or line bound.
    LimitExceeded(&'static str),
    /// Malformed line or section header in a unit file.
    SyntaxError {
        /// 1-based line number.
        line: usize,
        /// Short diagnostic message.
        reason: &'static str,
    },
    /// Key-value directive appeared before any `[Section]` header.
    DirectiveOutsideSection {
        /// 1-based line number.
        line: usize,
    },
    /// Unknown `%` specifier token encountered.
    UnknownSpecifier(char),
    /// Trailing lone `%` at end of input string.
    TruncatedSpecifier,
    /// Specifier substitution contained control/NUL bytes or path traversal.
    UnsafeSpecifierValue(char),
    /// Referenced unit does not exist in the solver graph.
    UnknownUnit(String),
    /// Ordering cycle detected among active units.
    DependencyCycle(Vec<String>),
    /// Two conflicting units were requested together in the same transaction.
    Conflict {
        /// First unit name.
        first: String,
        /// Conflicting unit name.
        second: String,
    },
    /// Illegal unit or job state transition.
    InvalidTransition {
        /// Machine name (`active` or `job`).
        machine: &'static str,
        /// Current state label.
        from: &'static str,
        /// Event label.
        event: &'static str,
    },
}

impl fmt::Display for UnitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUnitName(name) => write!(f, "invalid unit name: {name}"),
            Self::InvalidDropInName(name) => write!(f, "invalid drop-in name: {name}"),
            Self::LimitExceeded(what) => write!(f, "limit exceeded: {what}"),
            Self::SyntaxError { line, reason } => write!(f, "line {line}: {reason}"),
            Self::DirectiveOutsideSection { line } => {
                write!(f, "line {line}: directive outside section")
            }
            Self::UnknownSpecifier(ch) => write!(f, "unknown specifier '%{ch}'"),
            Self::TruncatedSpecifier => write!(f, "truncated '%' specifier"),
            Self::UnsafeSpecifierValue(ch) => {
                write!(f, "unsafe value substituted for specifier '%{ch}'")
            }
            Self::UnknownUnit(name) => write!(f, "unknown unit: {name}"),
            Self::DependencyCycle(cycle) => write!(f, "dependency cycle: {}", cycle.join(", ")),
            Self::Conflict { first, second } => {
                write!(f, "conflicting units in transaction: {first} vs {second}")
            }
            Self::InvalidTransition {
                machine,
                from,
                event,
            } => write!(f, "invalid {machine} transition from {from} on {event}"),
        }
    }
}

impl std::error::Error for UnitError {}
