//! Canonical validated early boot pseudo-filesystem mount plan.

use crate::InitError;

/// One early boot mount entry executed by PID 1 before starting targets.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EarlyMountEntry {
    /// Mount source (e.g. `"proc"`, `"tmpfs"`).
    pub source: &'static str,
    /// Absolute mountpoint path (no `..`, no NUL).
    pub target: &'static str,
    /// Filesystem type (e.g. `"proc"`, `"sysfs"`, `"devtmpfs"`, `"cgroup2"`).
    pub fstype: &'static str,
    /// Comma-separated mount options.
    pub options: &'static str,
}

/// Canonical ordered early boot mounts for ElyOS PID 1.
#[must_use]
pub fn default_early_boot_mounts() -> Vec<EarlyMountEntry> {
    vec![
        EarlyMountEntry {
            source: "proc",
            target: "/proc",
            fstype: "proc",
            options: "nosuid,nodev,noexec",
        },
        EarlyMountEntry {
            source: "sysfs",
            target: "/sys",
            fstype: "sysfs",
            options: "nosuid,nodev,noexec",
        },
        EarlyMountEntry {
            source: "devtmpfs",
            target: "/dev",
            fstype: "devtmpfs",
            options: "nosuid,mode=0755",
        },
        EarlyMountEntry {
            source: "devpts",
            target: "/dev/pts",
            fstype: "devpts",
            options: "nosuid,noexec,mode=0620",
        },
        EarlyMountEntry {
            source: "tmpfs",
            target: "/dev/shm",
            fstype: "tmpfs",
            options: "nosuid,nodev",
        },
        EarlyMountEntry {
            source: "tmpfs",
            target: "/run",
            fstype: "tmpfs",
            options: "nosuid,nodev,mode=0755",
        },
        EarlyMountEntry {
            source: "cgroup2",
            target: "/sys/fs/cgroup",
            fstype: "cgroup2",
            options: "nosuid,nodev,noexec",
        },
        EarlyMountEntry {
            source: "tmpfs",
            target: "/tmp",
            fstype: "tmpfs",
            options: "nosuid,nodev,mode=1777",
        },
    ]
}

/// Validate an early boot mount entry against traversal, NUL, and empty fields.
pub fn validate_early_mount(entry: &EarlyMountEntry) -> Result<(), InitError> {
    if entry.source.is_empty() || entry.fstype.is_empty() {
        return Err(InitError::InvalidMountEntry(entry.target.to_string()));
    }
    if !entry.target.starts_with('/')
        || entry.target.bytes().any(|b| b < 0x21 || b == 0x7f)
        || entry.target.contains("..")
        || entry.target.contains('\\')
    {
        return Err(InitError::InvalidMountEntry(entry.target.to_string()));
    }
    Ok(())
}
