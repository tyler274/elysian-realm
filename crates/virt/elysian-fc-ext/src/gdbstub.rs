//! Pure-Rust `gdbstub` endpoint policy validator (`M46.4`, `DAB-1946`).
//!
//! Default is strictly [`GdbEndpoint::Disabled`]. Enabled endpoints may bind
//! only to `127.0.0.1:<1024..=65535>` or to a `0600` Unix domain socket under
//! `/agents/elysian/vms/` or `/run/elysian-`.

use alloc::string::String;

use crate::config::FcExtError;

/// Minimum allowed unprivileged TCP port for `gdbstub`.
pub const GDB_PORT_MIN: u16 = 1024;
/// Maximum allowed TCP port for `gdbstub`.
pub const GDB_PORT_MAX: u16 = 65_535;
/// Maximum allowed Unix domain socket path length (`sun_path` safe bound).
pub const MAX_GDB_SOCKET_PATH: usize = 108;
/// Required restrictive file mode for `gdbstub` Unix sockets (`0600`).
pub const GDB_UNIX_SOCKET_MODE: u32 = 0o600;
/// Allowed directory/file prefixes for `gdbstub` Unix domain sockets.
pub const ALLOWED_UNIX_PREFIXES: [&str; 2] = ["/agents/elysian/vms/", "/run/elysian-"];

/// Validated `gdbstub` transport configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum GdbEndpoint {
    /// GDB stub disabled (default).
    #[default]
    Disabled,
    /// Loopback TCP endpoint (`127.0.0.1:<1024..=65535>`).
    LoopbackTcp {
        /// IPv4 bind address (must be `[127, 0, 0, 1]`).
        ip: [u8; 4],
        /// TCP port (must be in `1024..=65535`).
        port: u16,
    },
    /// Restrictive Unix domain socket endpoint (`mode == 0o600`).
    UnixSocket {
        /// Absolute socket path under an allowlisted prefix.
        path: String,
        /// POSIX permission mode bits (must equal `0o600`).
        mode: u32,
    },
}

/// Pure const validator for loopback TCP endpoint parameters.
#[must_use]
pub const fn is_valid_gdb_tcp(ip: [u8; 4], port: u16) -> bool {
    ip[0] == 127 && ip[1] == 0 && ip[2] == 0 && ip[3] == 1 && port >= GDB_PORT_MIN
}

/// Validates a [`GdbEndpoint`] against loopback, port, prefix, traversal, and
/// mode policies.
pub fn validate_gdb_endpoint(endpoint: &GdbEndpoint) -> Result<(), FcExtError> {
    match endpoint {
        GdbEndpoint::Disabled => Ok(()),
        GdbEndpoint::LoopbackTcp { ip, port } => {
            if !is_valid_gdb_tcp(*ip, *port) {
                return Err(FcExtError::InvalidGdbEndpoint);
            }
            Ok(())
        }
        GdbEndpoint::UnixSocket { path, mode } => {
            if *mode != GDB_UNIX_SOCKET_MODE {
                return Err(FcExtError::InvalidGdbEndpoint);
            }
            if path.is_empty() || path.len() > MAX_GDB_SOCKET_PATH {
                return Err(FcExtError::InvalidGdbEndpoint);
            }
            if path
                .bytes()
                .any(|b| b <= 0x20 || b == 0x7F || b == b'\\' || b == b':')
            {
                return Err(FcExtError::InvalidGdbEndpoint);
            }
            if path.contains("//") || path.ends_with('/') {
                return Err(FcExtError::InvalidGdbEndpoint);
            }
            let Some(matched_prefix) = ALLOWED_UNIX_PREFIXES
                .iter()
                .copied()
                .find(|prefix| path.starts_with(prefix))
            else {
                return Err(FcExtError::InvalidGdbEndpoint);
            };
            let rest = &path[matched_prefix.len()..];
            if rest.is_empty() {
                return Err(FcExtError::InvalidGdbEndpoint);
            }
            for seg in path.split('/') {
                if seg == "." || seg == ".." {
                    return Err(FcExtError::InvalidGdbEndpoint);
                }
            }
            Ok(())
        }
    }
}
