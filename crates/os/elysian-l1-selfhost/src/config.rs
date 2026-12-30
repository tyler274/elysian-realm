// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Fail-closed policy validation for persistent `PhiLia093 -> Elysia` L1 roots,
//! `ro,nosuid,nodev,noexec` cache mounts, and `elysian-sovereign-ssh` (`DAB-1631`).

/// Required ZFS pool sector-alignment exponent (4 KiB native sectors).
pub const REQUIRED_ASHIFT: u8 = 12;

/// Minimum allowed unprivileged loopback SSH forward port.
pub const MIN_SSH_PORT: u16 = 1024;

/// Maximum permitted path or dataset identifier length.
pub const MAX_PATH_LEN: usize = 256;

/// Maximum permitted single-line Ed25519 public key length.
pub const MAX_ED25519_KEY_LEN: usize = 512;

/// Required ZFS dataset prefix confining L1 sub-host storage away from `rpool`.
pub const ALLOWED_DATASET_PREFIX: &str = "agents/elysian/vms/";

/// Fail-closed validation errors for an L1 self-host specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelfhostError {
    /// Dataset name or path was empty or exceeded [`MAX_PATH_LEN`].
    InvalidLength,
    /// Path or dataset contained forbidden characters (`..`, `.zfs`, `\`, control bytes).
    ForbiddenPathElement,
    /// Dataset did not reside under `agents/elysian/vms/` or targeted `rpool`/`boot`.
    DisallowedDataset,
    /// ZFS `ashift` was not equal to [`REQUIRED_ASHIFT`] (`12`).
    InvalidAshift,
    /// Cache mount missed any required flag (`ro`, `nosuid`, `nodev`, `noexec`).
    InsecureCacheMount,
    /// SSH policy permitted non-loopback bind, password auth, or privileged port.
    InsecureSshPolicy,
    /// SSH authorized key was not a plain `ssh-ed25519` or `sk-ssh-ed25519@openssh.com` key.
    InvalidEd25519Key,
    /// `PhiLia093` boot entry path was empty, unsafe, or did not end in `.efi`.
    InvalidBootEntry,
    /// Self-host latch is faulted or epoch saturated.
    LatchFaulted,
    /// Self-host readiness transition violated prerequisite ordering.
    InvalidTransition,
}

/// Persistent `elysia-zfs` L1 root configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct L1ZfsRootConfig<'a> {
    /// Target dataset path (must start with `agents/elysian/vms/`).
    pub dataset: &'a str,
    /// ZFS pool sector-alignment exponent (must be `12`).
    pub ashift: u8,
    /// Whether encryption or explicit snapshot baseline is enabled.
    pub snapshot_verified: bool,
}

/// Read-only host cache mount flags policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheMountPolicy {
    /// Must be `true` (`ro`).
    pub read_only: bool,
    /// Must be `true` (`nosuid`).
    pub no_suid: bool,
    /// Must be `true` (`nodev`).
    pub no_dev: bool,
    /// Must be `true` (`noexec`).
    pub no_exec: bool,
}

/// Sovereign Ed25519 SSH control-plane policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SshControlPlanePolicy<'a> {
    /// Must be `true` (loopback-only `127.0.0.1` / `AF_VSOCK`).
    pub loopback_only: bool,
    /// Must be `false` (key-only Ed25519 auth).
    pub password_auth: bool,
    /// Forwarded TCP port (`>= 1024`).
    pub port: u16,
    /// Authorized Ed25519 public key line (zero forced options or control bytes).
    pub authorized_key: &'a str,
}

/// `PhiLia093` boot entry selecting `Elysia` as the default L1 kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhiliaBootEntry<'a> {
    /// Relative ESP path to the default kernel EFI binary.
    pub efi_path: &'a str,
    /// Whether this entry is marked default in `philia093.toml`.
    pub is_default: bool,
}

/// Returns `true` when all four hardening flags are enabled on a cache mount.
#[inline]
#[must_use]
pub const fn is_cache_policy_secure(p: CacheMountPolicy) -> bool {
    p.read_only && p.no_suid && p.no_dev && p.no_exec
}

/// Returns `true` when SSH port is unprivileged (`>= 1024`), loopback-only, and key-only.
#[inline]
#[must_use]
pub const fn is_ssh_policy_base_secure(
    loopback_only: bool,
    password_auth: bool,
    port: u16,
) -> bool {
    loopback_only && !password_auth && port >= MIN_SSH_PORT
}

fn has_forbidden_path_bytes(s: &str) -> bool {
    if s.is_empty() || s.len() > MAX_PATH_LEN {
        return true;
    }
    if s.contains("..") || s.contains(".zfs") || s.contains('\\') || s.contains(',') {
        return true;
    }
    s.bytes().any(|b| b < 0x20 || b == 0x7F)
}

/// Validate a persistent `elysia-zfs` L1 root dataset specification.
pub fn validate_zfs_root(cfg: L1ZfsRootConfig<'_>) -> Result<(), SelfhostError> {
    if cfg.ashift != REQUIRED_ASHIFT {
        return Err(SelfhostError::InvalidAshift);
    }
    if has_forbidden_path_bytes(cfg.dataset) {
        return Err(SelfhostError::ForbiddenPathElement);
    }
    if cfg.dataset.starts_with("rpool") || cfg.dataset.starts_with("/boot") {
        return Err(SelfhostError::DisallowedDataset);
    }
    if !cfg.dataset.starts_with(ALLOWED_DATASET_PREFIX)
        || cfg.dataset.len() <= ALLOWED_DATASET_PREFIX.len()
    {
        return Err(SelfhostError::DisallowedDataset);
    }
    Ok(())
}

/// Validate the host cache mount policy (`ro,nosuid,nodev,noexec`).
pub const fn validate_cache_policy(policy: CacheMountPolicy) -> Result<(), SelfhostError> {
    if is_cache_policy_secure(policy) {
        Ok(())
    } else {
        Err(SelfhostError::InsecureCacheMount)
    }
}

/// Validate a plain single-line Ed25519 SSH public key (no forced options).
pub fn validate_ed25519_key(key: &str) -> Result<(), SelfhostError> {
    if key.is_empty() || key.len() > MAX_ED25519_KEY_LEN {
        return Err(SelfhostError::InvalidEd25519Key);
    }
    if key.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(SelfhostError::InvalidEd25519Key);
    }
    let mut parts = key.split(' ');
    let Some(algo) = parts.next() else {
        return Err(SelfhostError::InvalidEd25519Key);
    };
    if algo != "ssh-ed25519" && algo != "sk-ssh-ed25519@openssh.com" {
        return Err(SelfhostError::InvalidEd25519Key);
    }
    let Some(blob) = parts.next() else {
        return Err(SelfhostError::InvalidEd25519Key);
    };
    if blob.len() < 16
        || !blob
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        return Err(SelfhostError::InvalidEd25519Key);
    }
    if let Some(comment) = parts.next()
        && !comment.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b':' | b'+' | b'-')
        })
    {
        return Err(SelfhostError::InvalidEd25519Key);
    }
    if parts.next().is_some() {
        return Err(SelfhostError::InvalidEd25519Key);
    }
    Ok(())
}

/// Validate the sovereign Ed25519 SSH control-plane policy.
pub fn validate_ssh_policy(policy: SshControlPlanePolicy<'_>) -> Result<(), SelfhostError> {
    if !is_ssh_policy_base_secure(policy.loopback_only, policy.password_auth, policy.port) {
        return Err(SelfhostError::InsecureSshPolicy);
    }
    validate_ed25519_key(policy.authorized_key)
}

/// Validate a `PhiLia093` EFI boot entry specification.
pub fn validate_philia_boot_entry(entry: PhiliaBootEntry<'_>) -> Result<(), SelfhostError> {
    if has_forbidden_path_bytes(entry.efi_path) {
        return Err(SelfhostError::InvalidBootEntry);
    }
    if !entry.efi_path.ends_with(".efi") && !entry.efi_path.ends_with(".EFI") {
        return Err(SelfhostError::InvalidBootEntry);
    }
    Ok(())
}

/// Validate a complete L1 self-host deployment specification fail-closed.
pub fn validate_selfhost_spec(
    root: L1ZfsRootConfig<'_>,
    cache: CacheMountPolicy,
    ssh: SshControlPlanePolicy<'_>,
    boot: PhiliaBootEntry<'_>,
) -> Result<(), SelfhostError> {
    validate_zfs_root(root)?;
    validate_cache_policy(cache)?;
    validate_ssh_policy(ssh)?;
    validate_philia_boot_entry(boot)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYNTH_KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISyntheticTestBlobOnly000000000000 test@l1";

    #[test]
    fn accepts_valid_spec_and_rejects_violations() {
        let root = L1ZfsRootConfig {
            dataset: "agents/elysian/vms/l1-elysia-root",
            ashift: 12,
            snapshot_verified: true,
        };
        let cache = CacheMountPolicy {
            read_only: true,
            no_suid: true,
            no_dev: true,
            no_exec: true,
        };
        let ssh = SshControlPlanePolicy {
            loopback_only: true,
            password_auth: false,
            port: 2222,
            authorized_key: SYNTH_KEY,
        };
        let boot = PhiliaBootEntry {
            efi_path: "/EFI/ELYSIA/elysia-x86_64.efi",
            is_default: true,
        };
        assert_eq!(validate_selfhost_spec(root, cache, ssh, boot), Ok(()));

        assert_eq!(
            validate_zfs_root(L1ZfsRootConfig {
                dataset: "rpool/root",
                ashift: 12,
                snapshot_verified: false
            }),
            Err(SelfhostError::DisallowedDataset)
        );
        assert_eq!(
            validate_zfs_root(L1ZfsRootConfig {
                dataset: "agents/elysian/vms/l1",
                ashift: 9,
                snapshot_verified: false
            }),
            Err(SelfhostError::InvalidAshift)
        );
        assert_eq!(
            validate_cache_policy(CacheMountPolicy {
                no_exec: false,
                ..cache
            }),
            Err(SelfhostError::InsecureCacheMount)
        );
        assert_eq!(
            validate_ssh_policy(SshControlPlanePolicy {
                loopback_only: false,
                ..ssh
            }),
            Err(SelfhostError::InsecureSshPolicy)
        );
        assert_eq!(
            validate_ed25519_key("command=\"/bin/sh\" ssh-ed25519 AAAAAAAAAAAAAAAAAAAA bad"),
            Err(SelfhostError::InvalidEd25519Key)
        );
        assert_eq!(
            validate_philia_boot_entry(PhiliaBootEntry {
                efi_path: "/EFI/../bad.efi",
                is_default: true
            }),
            Err(SelfhostError::InvalidBootEntry)
        );
    }
}
