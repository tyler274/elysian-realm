//! Fail-closed subprocess confinement policy for invoking an optional,
//! unmodified user-supplied external `simpipe` binary.

use crate::error::OracleError;
use crate::preset::{MAX_ARG_LEN, MAX_WORKLOAD_NAME_LEN};

/// Minimum allowed wall-clock timeout in seconds.
pub const MIN_TIMEOUT_SECS: u64 = 1;
/// Maximum allowed wall-clock timeout in seconds.
pub const MAX_TIMEOUT_SECS: u64 = 300;
/// Default wall-clock timeout in seconds.
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;

/// Minimum allowed stdout/stderr byte cap.
pub const MIN_OUTPUT_BYTES: usize = 256;
/// Maximum allowed stdout/stderr byte cap (1 MiB).
pub const MAX_OUTPUT_BYTES: usize = 1_048_576;
/// Default stdout/stderr byte cap (64 KiB).
pub const DEFAULT_OUTPUT_BYTES: usize = 65_536;

/// Maximum permitted path length for external binaries and workloads.
pub const MAX_PATH_LEN: usize = 256;

/// Maximum permitted number of explicitly inherited environment variables.
pub const MAX_ENV_ALLOWLIST: usize = 0;

/// Allowlisted absolute directories for an external `simpipe` executable.
pub const ALLOWLISTED_BIN_DIRS: [&str; 5] = [
    "/usr/bin/",
    "/usr/local/bin/",
    "/nix/store/",
    "/run/current-system/sw/bin/",
    "/opt/simpipe/bin/",
];

/// Allowlisted executable basenames.
pub const ALLOWLISTED_BIN_NAMES: [&str; 1] = ["simpipe"];

/// Denied path roots that must never host external oracle binaries or workloads.
pub const DENIED_PATH_PREFIXES: [&str; 10] = [
    "/tmp",
    "/var/tmp",
    "/dev",
    "/proc",
    "/sys",
    "/etc",
    "/boot",
    "/rpool",
    "/home",
    "/var/lib/sbctl",
];

/// Confinement policy governing an external black-box oracle subprocess.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfinementPolicy {
    /// Wall-clock timeout in seconds (`MIN_TIMEOUT_SECS..=MAX_TIMEOUT_SECS`).
    pub timeout_secs: u64,
    /// Hard cap on captured stdout and stderr bytes (`MIN_OUTPUT_BYTES..=MAX_OUTPUT_BYTES`).
    pub max_output_bytes: usize,
    /// Require `env_clear()` prior to spawning.
    pub clear_env: bool,
    /// Number of explicitly allowed environment variables (must be `0`).
    pub env_entries: usize,
    /// Require read-only workload mount verification.
    pub read_only_workload: bool,
    /// Reject symbolic links for both binary and workload paths.
    pub reject_symlinks: bool,
}

impl Default for ConfinementPolicy {
    fn default() -> Self {
        Self::strict()
    }
}

impl ConfinementPolicy {
    /// Returns the strictest default confinement policy.
    pub const fn strict() -> Self {
        Self {
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            max_output_bytes: DEFAULT_OUTPUT_BYTES,
            clear_env: true,
            env_entries: 0,
            read_only_workload: true,
            reject_symlinks: true,
        }
    }

    /// Validates that every confinement invariant is enabled and in bounds.
    pub const fn validate(&self) -> Result<(), OracleError> {
        if self.timeout_secs < MIN_TIMEOUT_SECS || self.timeout_secs > MAX_TIMEOUT_SECS {
            return Err(OracleError::TimeoutOutOfRange);
        }
        if self.max_output_bytes < MIN_OUTPUT_BYTES || self.max_output_bytes > MAX_OUTPUT_BYTES {
            return Err(OracleError::OutputLimitOutOfRange);
        }
        if !self.clear_env || self.env_entries > MAX_ENV_ALLOWLIST {
            return Err(OracleError::EnvNotCleared);
        }
        if !self.read_only_workload {
            return Err(OracleError::WorkloadNotReadOnly);
        }
        if !self.reject_symlinks {
            return Err(OracleError::SymlinkRejected);
        }
        Ok(())
    }
}

/// Checks whether a byte is in the strict safe-character set for CLI args.
const fn is_safe_arg_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'=' | b':' | b'-' | b'+')
}

/// Validates a single subprocess argument token against shell metacharacters,
/// whitespace, NUL/control bytes, traversal (`..`), and length limits.
pub fn is_safe_arg(arg: &str) -> bool {
    let bytes = arg.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ARG_LEN {
        return false;
    }
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if !is_safe_arg_byte(b) {
            return false;
        }
        if i + 1 < bytes.len() && b == b'.' && bytes[i + 1] == b'.' {
            return false;
        }
        i += 1;
    }
    true
}

/// Validates an abstract workload identifier (`[A-Za-z0-9_.-]`, no leading `.` or `-`, no `..`).
pub fn is_safe_workload_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_WORKLOAD_NAME_LEN {
        return false;
    }
    if bytes[0] == b'.' || bytes[0] == b'-' {
        return false;
    }
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')) {
            return false;
        }
        if i + 1 < bytes.len() && b == b'.' && bytes[i + 1] == b'.' {
            return false;
        }
        i += 1;
    }
    true
}

/// Validates common absolute path hygiene (length, leading `/`, safe ASCII,
/// no traversal, no redundant separators, not under denied prefixes).
pub fn validate_isolated_abs_path(path: &str) -> Result<(), OracleError> {
    let bytes = path.as_bytes();
    if bytes.len() < 2 || bytes.len() > MAX_PATH_LEN || bytes[0] != b'/' {
        return Err(OracleError::InvalidBinaryPath);
    }
    if bytes[bytes.len() - 1] == b'/' {
        return Err(OracleError::InvalidBinaryPath);
    }
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if !(b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'.' | b'-' | b'+')) {
            return Err(OracleError::UnsafeArgChar);
        }
        if i + 1 < bytes.len() {
            if b == b'.' && bytes[i + 1] == b'.' {
                return Err(OracleError::PathTraversal);
            }
            if b == b'/' && bytes[i + 1] == b'/' {
                return Err(OracleError::InvalidBinaryPath);
            }
        }
        if i + 2 < bytes.len() && b == b'/' && bytes[i + 1] == b'.' && bytes[i + 2] == b'/' {
            return Err(OracleError::PathTraversal);
        }
        i += 1;
    }
    if path.ends_with("/.") {
        return Err(OracleError::PathTraversal);
    }
    if is_denied_prefix(path) {
        return Err(OracleError::PathTraversal);
    }
    Ok(())
}

/// Returns `true` if `path` equals or lies beneath a denied root prefix
/// (ASCII case-insensitive).
pub fn is_denied_prefix(path: &str) -> bool {
    let p = path.as_bytes();
    for prefix in DENIED_PATH_PREFIXES {
        let pref = prefix.as_bytes();
        if p.len() < pref.len() {
            continue;
        }
        let mut matched = true;
        let mut i = 0usize;
        while i < pref.len() {
            if p[i].to_ascii_lowercase() != pref[i] {
                matched = false;
                break;
            }
            i += 1;
        }
        if matched && (p.len() == pref.len() || p[pref.len()] == b'/') {
            return true;
        }
    }
    false
}

/// Extracts the basename after the final `/` in a validated absolute path.
fn basename(path: &str) -> &str {
    let bytes = path.as_bytes();
    let mut i = bytes.len();
    while i > 0 {
        i -= 1;
        if bytes[i] == b'/' {
            return &path[i + 1..];
        }
    }
    path
}

fn find_slash(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'/' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn contains_slash(s: &str) -> bool {
    find_slash(s).is_some()
}

/// Pure confinement validator for an external `simpipe` executable path.
pub fn validate_binary_path_policy(
    path: &str,
    is_symlink: bool,
    is_canonical: bool,
    is_regular_file: bool,
) -> Result<(), OracleError> {
    if is_symlink {
        return Err(OracleError::SymlinkRejected);
    }
    if !is_canonical {
        return Err(OracleError::InvalidBinaryPath);
    }
    if !is_regular_file {
        return Err(OracleError::NotRegularFile);
    }
    validate_isolated_abs_path(path)?;

    let mut dir_ok = false;
    for dir in ALLOWLISTED_BIN_DIRS {
        if let Some(rest) = path.strip_prefix(dir) {
            // For `/nix/store/`, require `/nix/store/<store-entry>/bin/<name>`.
            if dir == "/nix/store/" {
                if let Some(slash_pos) = find_slash(rest) {
                    let tail = &rest[slash_pos + 1..];
                    if let Some(name) = tail.strip_prefix("bin/")
                        && !contains_slash(name)
                    {
                        dir_ok = true;
                    }
                }
            } else if !contains_slash(rest) {
                dir_ok = true;
            }
            break;
        }
    }
    if !dir_ok {
        return Err(OracleError::DisallowedBinaryDir);
    }

    let name = basename(path);
    if !ALLOWLISTED_BIN_NAMES.contains(&name) {
        return Err(OracleError::DisallowedBinaryName);
    }
    Ok(())
}

/// Pure confinement validator for a static workload input path and mount state.
pub fn validate_workload_mount(
    path: &str,
    is_symlink: bool,
    is_canonical: bool,
    is_read_only: bool,
) -> Result<(), OracleError> {
    if is_symlink {
        return Err(OracleError::SymlinkRejected);
    }
    if !is_canonical {
        return Err(OracleError::WorkloadPathInvalid);
    }
    if !is_read_only {
        return Err(OracleError::WorkloadNotReadOnly);
    }
    validate_isolated_abs_path(path).map_err(|_| OracleError::WorkloadPathInvalid)
}
