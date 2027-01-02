//! Error types returned by `elysian-wayland-core`.

use std::fmt;

/// Errors produced by Wayland wire decoding/encoding, registry operations,
/// XKB translation, and pointer/gesture state machines.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WaylandError {
    /// Fewer bytes were supplied than required by the header or message length.
    TruncatedFrame {
        /// Bytes required.
        expected: usize,
        /// Bytes available.
        available: usize,
    },
    /// Message header `size` field is smaller than [`crate::WL_HEADER_BYTES`].
    InvalidHeaderSize(usize),
    /// Total message size exceeds [`crate::MAX_WL_MSG_BYTES`].
    MessageTooLarge {
        /// Requested or decoded byte length.
        size: usize,
        /// Configured hard maximum.
        limit: usize,
    },
    /// Message size is not a multiple of 4 bytes.
    UnalignedSize(usize),
    /// Argument count exceeds [`crate::wire::MAX_WL_ARGS`].
    TooManyArgs {
        /// Argument count supplied.
        count: usize,
        /// Maximum supported arguments per message.
        limit: usize,
    },
    /// Wire string was not valid UTF-8.
    InvalidStringEncoding,
    /// Wire string lacked its required trailing NUL byte or contained an interior NUL.
    StringMissingNul,
    /// Wire string length exceeds [`crate::wire::MAX_WL_STRING_BYTES`].
    StringTooLong {
        /// Byte length including NUL terminator.
        len: usize,
        /// Configured maximum.
        limit: usize,
    },
    /// Wire array payload exceeds [`crate::wire::MAX_WL_ARRAY_BYTES`].
    ArrayTooLarge {
        /// Array byte length.
        len: usize,
        /// Configured maximum.
        limit: usize,
    },
    /// `SCM_RIGHTS` file descriptor count exceeds per-message or in-flight budget.
    FdBudgetExceeded {
        /// Requested descriptor count.
        requested: usize,
        /// Configured limit.
        limit: usize,
    },
    /// Attempted to release more file descriptors than currently reserved.
    FdUnderflow,
    /// Object ID `0` is reserved and illegal on the Wayland wire.
    ObjectIdZero,
    /// Attempted to insert or bind an already-live object ID.
    ObjectAlreadyExists(u32),
    /// Referenced object ID is not live in the registry.
    UnknownObject(u32),
    /// Live object table reached [`crate::MAX_WL_OBJECTS`].
    RegistryFull {
        /// Configured capacity.
        limit: usize,
    },
    /// Referenced global ID is not currently advertised.
    GlobalNotFound(u32),
    /// Global table reached [`crate::registry::MAX_WL_GLOBALS`].
    TooManyGlobals {
        /// Configured capacity.
        limit: usize,
    },
    /// Interface name is unknown to the registry catalog.
    UnsupportedInterface(String),
    /// Requested bind version is zero or exceeds advertised maximum.
    VersionMismatch {
        /// Interface name.
        interface: String,
        /// Version requested by client.
        requested: u32,
        /// Maximum advertised version.
        max: u32,
    },
    /// Attempted to exceed the simultaneous pressed-key bound.
    TooManyPressedKeys {
        /// Configured limit.
        limit: usize,
    },
    /// Non-finite or out-of-range pointer/scroll/gesture value was supplied.
    InvalidPointerValue(&'static str),
    /// Illegal gesture state transition.
    InvalidGestureState(&'static str),
    /// Trailing unconsumed bytes remained inside a framed Wayland message.
    TrailingPayloadBytes(usize),
    /// Attached FD count did not match message signature.
    FdCountMismatch {
        /// Expected FDs from message signature.
        expected: usize,
        /// Attached FDs supplied by transport.
        attached: usize,
    },
}

impl fmt::Display for WaylandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedFrame {
                expected,
                available,
            } => write!(
                f,
                "truncated Wayland frame: need {expected} bytes, have {available}"
            ),
            Self::InvalidHeaderSize(sz) => write!(f, "invalid Wayland header size: {sz}"),
            Self::MessageTooLarge { size, limit } => {
                write!(f, "Wayland message size {size} exceeds limit {limit}")
            }
            Self::UnalignedSize(sz) => write!(f, "unaligned Wayland message size: {sz}"),
            Self::TooManyArgs { count, limit } => {
                write!(f, "Wayland argument count {count} exceeds limit {limit}")
            }
            Self::InvalidStringEncoding => write!(f, "invalid UTF-8 in Wayland string"),
            Self::StringMissingNul => write!(f, "invalid NUL framing in Wayland string"),
            Self::StringTooLong { len, limit } => {
                write!(f, "Wayland string length {len} exceeds limit {limit}")
            }
            Self::ArrayTooLarge { len, limit } => {
                write!(f, "Wayland array length {len} exceeds limit {limit}")
            }
            Self::FdBudgetExceeded { requested, limit } => {
                write!(
                    f,
                    "SCM_RIGHTS fd budget exceeded: requested {requested}, limit {limit}"
                )
            }
            Self::FdUnderflow => write!(f, "SCM_RIGHTS fd budget release underflow"),
            Self::ObjectIdZero => write!(f, "Wayland object ID 0 is reserved"),
            Self::ObjectAlreadyExists(id) => write!(f, "Wayland object ID already live: {id}"),
            Self::UnknownObject(id) => write!(f, "unknown Wayland object ID: {id}"),
            Self::RegistryFull { limit } => {
                write!(f, "Wayland object registry full (limit {limit})")
            }
            Self::GlobalNotFound(name) => write!(f, "unknown Wayland global: {name}"),
            Self::TooManyGlobals { limit } => {
                write!(f, "Wayland global table full (limit {limit})")
            }
            Self::UnsupportedInterface(iface) => {
                write!(f, "unsupported Wayland interface: {iface}")
            }
            Self::VersionMismatch {
                interface,
                requested,
                max,
            } => write!(
                f,
                "Wayland version mismatch for {interface}: requested {requested}, max {max}"
            ),
            Self::TooManyPressedKeys { limit } => {
                write!(f, "pressed key limit exceeded ({limit})")
            }
            Self::InvalidPointerValue(reason) => write!(f, "invalid pointer value: {reason}"),
            Self::InvalidGestureState(reason) => write!(f, "invalid gesture state: {reason}"),
            Self::TrailingPayloadBytes(n) => {
                write!(f, "{n} trailing unconsumed bytes in Wayland message")
            }
            Self::FdCountMismatch { expected, attached } => write!(
                f,
                "SCM_RIGHTS fd count mismatch: expected {expected}, attached {attached}"
            ),
        }
    }
}

impl std::error::Error for WaylandError {}
