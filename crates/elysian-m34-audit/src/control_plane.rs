// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! L1 `PhiLia093 -> Elysia` root ZFS dataset, cache mount, and Ed25519 SSH
//! control-plane isolation checks.

/// Required ZFS sector-alignment exponent (4 KiB native sectors).
pub const REQUIRED_ASHIFT: u8 = 12;
/// Minimum allowed unprivileged loopback SSH forward port.
pub const MIN_SSH_PORT: u16 = 1024;
/// Required ZFS dataset prefix confining L1 storage away from `rpool`.
pub const ALLOWED_DATASET_PREFIX: &str = "agents/elysian/vms/";

/// Returns `true` iff all four host-cache hardening flags (`ro`, `nosuid`,
/// `nodev`, `noexec`) are enabled.
#[inline]
#[must_use]
pub const fn is_cache_policy_hardened(
    read_only: bool,
    no_suid: bool,
    no_dev: bool,
    no_exec: bool,
) -> bool {
    read_only && no_suid && no_dev && no_exec
}

/// Returns `true` iff `dataset` is confined strictly beneath
/// `agents/elysian/vms/`, uses `ashift=12`, and avoids traversal/`rpool`/`/boot`.
#[must_use]
pub fn is_zfs_dataset_confined(dataset: &str, ashift: u8) -> bool {
    if ashift != REQUIRED_ASHIFT {
        return false;
    }
    if dataset.len() <= ALLOWED_DATASET_PREFIX.len() || !dataset.starts_with(ALLOWED_DATASET_PREFIX)
    {
        return false;
    }
    if dataset.contains("..")
        || dataset.contains(".zfs")
        || dataset.contains('\\')
        || dataset.contains(',')
        || dataset.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return false;
    }
    true
}

/// Returns `true` iff `key_line` starts with a plain Ed25519 key type (no
/// forced `command=`, `permitopen=`, or control bytes) and has two whitespace-
/// separated fields (`type base64`).
#[must_use]
pub fn is_plain_ed25519_key_header(key_line: &str) -> bool {
    let trimmed = key_line.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    let mut parts = trimmed.split_ascii_whitespace();
    let Some(algo) = parts.next() else {
        return false;
    };
    let Some(blob) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    (algo == "ssh-ed25519" || algo == "sk-ssh-ed25519@openssh.com") && blob.len() >= 16
}

/// Composite L1 control-plane isolation invariant.
#[inline]
#[must_use]
pub const fn is_l1_control_plane_safe(
    dataset_ok: bool,
    cache_hardened: bool,
    loopback_only: bool,
    password_auth: bool,
    port: u16,
    plain_ed25519: bool,
) -> bool {
    dataset_ok
        && cache_hardened
        && loopback_only
        && !password_auth
        && port >= MIN_SSH_PORT
        && plain_ed25519
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_plane_policies_fail_closed() {
        assert!(is_zfs_dataset_confined("agents/elysian/vms/l1-root", 12));
        assert!(!is_zfs_dataset_confined("agents/elysian/vms/l1-root", 9));
        assert!(!is_zfs_dataset_confined("rpool/data", 12));
        assert!(!is_zfs_dataset_confined("agents/elysian/vms/../rpool", 12));
        assert!(is_cache_policy_hardened(true, true, true, true));
        assert!(!is_cache_policy_hardened(true, true, true, false));
        assert!(is_plain_ed25519_key_header(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA"
        ));
        assert!(!is_plain_ed25519_key_header(
            "command=\"/bin/sh\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA"
        ));
        assert!(is_l1_control_plane_safe(
            true, true, true, false, 2222, true
        ));
        assert!(!is_l1_control_plane_safe(
            true, true, false, false, 2222, true
        ));
    }
}
