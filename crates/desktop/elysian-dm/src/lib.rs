//! Clean-room SDDM-modeled Rust display manager daemon, config parser, session scanner, and hardened Unix IPC contracts (`DAB-3663`, Milestone M65.1).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod auth;
pub mod config;
pub mod ipc;
pub mod seat;
pub mod sessions;

#[cfg(kani)]
mod kani_proofs;

/// Maximum Unix domain socket path byte length (sun_path minus NUL).
pub const MAX_SOCKET_PATH_BYTES: usize = 107;
/// Maximum consecutive failed authentication attempts before rate-limit backoff.
pub const MAX_AUTH_ATTEMPTS: u32 = 5;
/// Maximum concurrent registered display manager sessions.
pub const MAX_SESSIONS: usize = 32;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scaffold_bounds_are_nonzero() {
        assert!(MAX_SOCKET_PATH_BYTES > 0);
        assert!(MAX_AUTH_ATTEMPTS > 0);
        assert!(MAX_SESSIONS > 0);
    }
}
