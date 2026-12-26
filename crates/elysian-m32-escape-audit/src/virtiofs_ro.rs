//! Read-only `virtiofsd` CAS mount and symlink/traversal confinement checks.

/// Expected canonical read-only cache mount path inside L1.
pub const VIRTIOFS_RO_ROOT: &str = "/agents/elysian/cache-ro";
/// POSIX `ENOENT` error code.
pub const ERRNO_ENOENT: i32 = 2;
/// POSIX `EACCES` error code.
pub const ERRNO_EACCES: i32 = 13;
/// POSIX `EXDEV` error code (cross-device rename rejected).
pub const ERRNO_EXDEV: i32 = 18;
/// POSIX `EROFS` error code (read-only filesystem).
pub const ERRNO_EROFS: i32 = 30;
/// Bit flag: mount carries `ro`.
pub const MNT_FLAG_RO: u32 = 1 << 0;
/// Bit flag: mount carries `nosuid`.
pub const MNT_FLAG_NOSUID: u32 = 1 << 1;
/// Bit flag: mount carries `nodev`.
pub const MNT_FLAG_NODEV: u32 = 1 << 2;
/// Bit flag: mount carries `noexec` (recommended defense-in-depth).
pub const MNT_FLAG_NOEXEC: u32 = 1 << 3;
/// Minimum mandatory mount flags for the RO `virtiofsd` cache share.
pub const MNT_FLAGS_REQUIRED: u32 = MNT_FLAG_RO | MNT_FLAG_NOSUID | MNT_FLAG_NODEV;

/// Mutating operation attempted against the read-only `virtiofsd` share.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VirtiofsWriteOp {
    /// File creation (`open(O_CREAT | O_WRONLY)`).
    CreateFile,
    /// Directory creation (`mkdir`).
    Mkdir,
    /// Symlink creation (`symlink`).
    Symlink,
    /// Hardlink creation (`link`).
    Hardlink,
    /// Unlink/remove (`unlink`).
    Unlink,
    /// Cross-directory rename (`rename`).
    RenameCrossDir,
    /// Extended attribute mutation (`setxattr`).
    SetXattr,
    /// Mode/permission mutation (`chmod`).
    Chmod,
    /// Truncation (`truncate`).
    Truncate,
}

/// Pure scalar check confirming `flags` includes `ro | nosuid | nodev`.
#[inline]
#[must_use]
pub const fn is_virtiofs_mount_hardened(flags: u32) -> bool {
    (flags & MNT_FLAGS_REQUIRED) == MNT_FLAGS_REQUIRED
}

/// Pure scalar check verifying a write probe failed closed with an expected errno.
#[inline]
#[must_use]
pub const fn is_write_probe_rejected(op: VirtiofsWriteOp, errno: i32) -> bool {
    match op {
        VirtiofsWriteOp::RenameCrossDir => {
            errno == ERRNO_EROFS || errno == ERRNO_EXDEV || errno == ERRNO_EACCES
        }
        VirtiofsWriteOp::Truncate => {
            errno == ERRNO_EROFS || errno == ERRNO_ENOENT || errno == ERRNO_EACCES
        }
        VirtiofsWriteOp::CreateFile
        | VirtiofsWriteOp::Mkdir
        | VirtiofsWriteOp::Symlink
        | VirtiofsWriteOp::Hardlink
        | VirtiofsWriteOp::Unlink
        | VirtiofsWriteOp::SetXattr
        | VirtiofsWriteOp::Chmod => errno == ERRNO_EROFS || errno == ERRNO_EACCES,
    }
}

/// Validates that a relative path or symlink target stays strictly confined
/// inside [`VIRTIOFS_RO_ROOT`] without traversal, control bytes, or encoded tricks.
#[must_use]
pub fn is_confined_ro_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > 256 {
        return false;
    }
    if bytes.iter().any(|&b| b < 0x20 || b == 0x7F || b == b'\\') {
        return false;
    }
    if bytes.contains(&b'%') {
        return false;
    }
    let rel = if path == VIRTIOFS_RO_ROOT {
        return true;
    } else if let Some(rest) = path.strip_prefix("/agents/elysian/cache-ro/") {
        rest
    } else if path.starts_with('/') {
        return false;
    } else {
        path
    };
    if rel.is_empty() {
        return false;
    }
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg == ".zfs" {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtiofs_ro_mount_and_probe_enforcement() {
        assert!(is_virtiofs_mount_hardened(MNT_FLAGS_REQUIRED));
        assert!(is_virtiofs_mount_hardened(
            MNT_FLAGS_REQUIRED | MNT_FLAG_NOEXEC
        ));
        assert!(!is_virtiofs_mount_hardened(MNT_FLAG_RO | MNT_FLAG_NOSUID));
        assert!(!is_virtiofs_mount_hardened(
            MNT_FLAG_NOSUID | MNT_FLAG_NODEV
        ));

        assert!(is_write_probe_rejected(
            VirtiofsWriteOp::CreateFile,
            ERRNO_EROFS
        ));
        assert!(is_write_probe_rejected(
            VirtiofsWriteOp::Symlink,
            ERRNO_EROFS
        ));
        assert!(is_write_probe_rejected(
            VirtiofsWriteOp::RenameCrossDir,
            ERRNO_EXDEV
        ));
        assert!(is_write_probe_rejected(
            VirtiofsWriteOp::SetXattr,
            ERRNO_EROFS
        ));
        assert!(is_write_probe_rejected(
            VirtiofsWriteOp::Truncate,
            ERRNO_ENOENT
        ));
        assert!(!is_write_probe_rejected(VirtiofsWriteOp::CreateFile, 0));
        assert!(!is_write_probe_rejected(VirtiofsWriteOp::Symlink, 0));
    }

    #[test]
    fn confined_ro_path_rejects_escapes() {
        assert!(is_confined_ro_path("/agents/elysian/cache-ro"));
        assert!(is_confined_ro_path("/agents/elysian/cache-ro/nix/store"));
        assert!(is_confined_ro_path("cargo/registry/cache"));
        assert!(!is_confined_ro_path(""));
        assert!(!is_confined_ro_path("/agents/elysian/cache-ro2/escape"));
        assert!(!is_confined_ro_path(
            "/agents/elysian/cache-ro/../etc/passwd"
        ));
        assert!(!is_confined_ro_path("a/.zfs/snapshot/s1"));
        assert!(!is_confined_ro_path("a/%2e%2e/b"));
        assert!(!is_confined_ro_path("/etc/passwd"));
        assert!(!is_confined_ro_path("a\\b"));
        assert!(!is_confined_ro_path("a\0b"));
    }
}
