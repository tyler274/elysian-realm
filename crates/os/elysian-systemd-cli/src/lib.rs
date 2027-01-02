//! Clean-room pure-safe CLI suite, D-Bus object-tree dispatcher, and Varlink
//! service endpoints for Elysia (`DAB-2005`, Milestone `M47.5`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::fmt;

pub mod cli;
pub mod dbus;
pub mod ipc_client;
pub mod latch;
pub mod varlink;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use cli::{CliOutput, CliTool, SystemState, UnitRecord, dispatch, json_escape};
pub use ipc_client::{
    DEFAULT_IPC_TIMEOUT, DEFAULT_JOURNAL_QUERY_SOCKET, DEFAULT_LOGIND_SOCKET,
    DEFAULT_SYSTEMD_CONTROL_SOCKET, IpcConfig, IpcError, MAX_IPC_FRAME_BYTES,
    MAX_UNIX_SUN_PATH_BYTES, build_notify_payload, dispatch_with_ipc, send_ipc_line,
    send_notify_datagram, validate_socket_path,
};
pub use dbus::{
    DBUS_ERR_ACCESS_DENIED, DBUS_ERR_INVALID_ARGS, DBUS_ERR_UNKNOWN_INTERFACE,
    DBUS_ERR_UNKNOWN_METHOD, DBUS_ERR_UNKNOWN_OBJECT, DbusCall, DbusDispatcher, DbusReply,
    HOSTNAMED_IFACE, HOSTNAMED_PATH, LOGIN1_IFACE, LOGIN1_PATH, RESOLVE1_IFACE, RESOLVE1_PATH,
    SYSTEMD1_IFACE, SYSTEMD1_PATH, TIMEDATE1_IFACE, TIMEDATE1_PATH,
};
pub use latch::{
    AtomicCliState, CLI_ACTIVE_MASK, CLI_EPOCH_MASK, CLI_EPOCH_SHIFT, CLI_FAULT_BIT,
    pack_cli_state, unpack_cli_state,
};
pub use varlink::{
    MAX_VARLINK_MSG_BYTES, VARLINK_ERR_INTERFACE_NOT_FOUND, VARLINK_ERR_INVALID_PARAMETER,
    VARLINK_ERR_METHOD_NOT_FOUND, VARLINK_HOSTNAME_IFACE, VARLINK_LOGIN_IFACE,
    VARLINK_RESOLVE_IFACE, VARLINK_USERDB_IFACE, VarlinkCall, VarlinkDispatcher, VarlinkReply,
};

/// Maximum number of CLI arguments accepted in one dispatch call.
pub const MAX_CLI_ARGS: usize = 256;

/// Maximum byte length of a single CLI argument.
pub const MAX_CLI_ARG_LEN: usize = 4_096;

/// Errors returned by `elysian-systemd-cli` dispatchers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CliError {
    /// Argument count or byte length exceeded safety limits.
    LimitExceeded(&'static str),
    /// Malformed or unsafe input rejected before execution.
    InvalidInput(&'static str),
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LimitExceeded(what) => write!(f, "limit exceeded: {what}"),
            Self::InvalidInput(what) => write!(f, "invalid input: {what}"),
        }
    }
}

impl std::error::Error for CliError {}

/// Validate that a CLI argument slice is bounded and free of NUL bytes.
pub fn validate_args(args: &[&str]) -> Result<(), CliError> {
    if args.len() > MAX_CLI_ARGS {
        return Err(CliError::LimitExceeded("cli argument count"));
    }
    for arg in args {
        if arg.len() > MAX_CLI_ARG_LEN {
            return Err(CliError::LimitExceeded("cli argument length"));
        }
        if arg.bytes().any(|b| b == 0) {
            return Err(CliError::InvalidInput("NUL byte in argument"));
        }
    }
    Ok(())
}

/// Returns `true` when `code` is a canonical POSIX/systemd CLI exit code.
#[must_use]
pub const fn is_canonical_exit_code(code: i32) -> bool {
    matches!(code, 0..=5)
}
