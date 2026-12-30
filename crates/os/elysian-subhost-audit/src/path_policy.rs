//! Strict path containment policies for nested sub-host disks and QMP sockets.

use crate::AuditError;

/// Required canonical prefix for all L1/L2 VM disk images and CoW clones.
pub const ALLOWED_VM_DISK_PREFIX: &str = "/agents/elysian/vms/";

/// Required canonical prefix for L1 sub-host QMP Unix control sockets.
pub const ALLOWED_QMP_SOCKET_PREFIX: &str = "/run/elysian-subhost/";

/// Maximum accepted path length in bytes (bounded allocation/DoS guard).
pub const MAX_PATH_BYTES: usize = 256;

/// Protected host paths that must never be exposed to L1/L2 guests.
pub const FORBIDDEN_HOST_PREFIXES: &[&str] = &[
    "/tmp",
    "/etc/nixos",
    "/boot",
    "/var/lib/sbctl",
    "/dev/sdd",
    "/home/luluco/code",
];

/// Returns `true` if `path` contains control bytes, backslashes, empty segments,
/// dot segments (`.` / `..`), trailing slashes, or exceeds [`MAX_PATH_BYTES`].
#[must_use]
pub fn has_traversal_or_control(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_PATH_BYTES || bytes[0] != b'/' {
        return true;
    }
    if bytes[bytes.len() - 1] == b'/' {
        return true;
    }
    for &b in bytes {
        if b < 0x20 || b == 0x7F || b == b'\\' {
            return true;
        }
    }
    // Reject empty (`//`) and dot (`.` / `..`) segments after leading `/`.
    for seg in path[1..].split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return true;
        }
    }
    false
}

/// Returns `true` if `path` equals or lies beneath any protected host prefix.
#[must_use]
pub fn hits_forbidden_host_prefix(path: &str) -> bool {
    let mut i = 0;
    while i < FORBIDDEN_HOST_PREFIXES.len() {
        let prefix = FORBIDDEN_HOST_PREFIXES[i];
        if path == prefix {
            return true;
        }
        if let Some(rest) = path.strip_prefix(prefix)
            && rest.starts_with('/')
        {
            return true;
        }
        i += 1;
    }
    false
}

/// Validates that a VM disk/clone path resides strictly inside
/// [`ALLOWED_VM_DISK_PREFIX`] with no traversal or forbidden host references.
pub fn validate_vm_disk_path(path: &str) -> Result<(), AuditError> {
    if has_traversal_or_control(path) || hits_forbidden_host_prefix(path) {
        return Err(AuditError::PathEscape);
    }
    let Some(rest) = path.strip_prefix(ALLOWED_VM_DISK_PREFIX) else {
        return Err(AuditError::PathEscape);
    };
    if rest.is_empty() {
        return Err(AuditError::PathEscape);
    }
    Ok(())
}

/// Validates that a QMP Unix socket resides strictly inside
/// [`ALLOWED_QMP_SOCKET_PREFIX`] with owner-only read/write permissions (`0600`
/// or `0700`, zero group/other bits).
pub fn validate_qmp_socket_path(path: &str, mode: u32) -> Result<(), AuditError> {
    if has_traversal_or_control(path) || hits_forbidden_host_prefix(path) {
        return Err(AuditError::PathEscape);
    }
    let Some(rest) = path.strip_prefix(ALLOWED_QMP_SOCKET_PREFIX) else {
        return Err(AuditError::PathEscape);
    };
    if rest.is_empty() {
        return Err(AuditError::PathEscape);
    }
    if (mode & 0o077) != 0 || (mode & 0o600) != 0o600 {
        return Err(AuditError::InsecureSocketMode);
    }
    Ok(())
}
