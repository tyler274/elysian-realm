// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Versioned cross-OS corpus manifest validation and offline read-only sandbox policy.

use crate::CorpusError;

/// Supported manifest schema version.
pub const APP_CORPUS_SCHEMA_VERSION: u32 = 1;
/// Required confinement prefix for all external release binary caches.
pub const CORPUS_CACHE_PREFIX: &str = "/agents/elysian/host/cache/app-corpus/";
/// Expected length of a lowercase hexadecimal SHA-256 digest.
pub const SHA256_HEX_LEN: usize = 64;
/// Maximum permitted app identifier length.
pub const MAX_APP_ID_LEN: usize = 64;
/// Maximum number of entries permitted in one corpus manifest.
pub const MAX_CORPUS_APPS: usize = 128;
/// Maximum peak RSS cap allowed per app (32 GiB in MiB).
pub const MAX_RSS_MIB: u32 = 32_768;
/// Maximum execution timeout allowed per app (1 hour).
pub const MAX_TIMEOUT_SECS: u32 = 3_600;
/// Maximum scratch disk quota allowed per app (64 GiB in MiB).
pub const MAX_DISK_MIB: u32 = 65_536;

/// Target executable OS/ABI family for one corpus entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OsAbi {
    /// Linux ELF64 executable (`linux-elf`).
    LinuxElf,
    /// Windows PE32+ executable (`win-pe64`).
    WinPe64,
    /// macOS Mach-O executable (`macos-macho`).
    MacosMacho,
}

impl OsAbi {
    /// Canonical lowercase ABI tag string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinuxElf => "linux-elf",
            Self::WinPe64 => "win-pe64",
            Self::MacosMacho => "macos-macho",
        }
    }
}

/// License classification enforced by the external-only license firewall.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LicenseClass {
    /// Permissive license (MIT/Apache-2.0/BSD).
    Permissive,
    /// Weak copyleft (LGPL/MPL) allowed strictly in external cache.
    WeakCopyleft,
    /// External unmodified binary oracle (black-box only, never committed).
    ExternalBlackBox,
    /// Forbidden source or unapproved redistribution class.
    ForbiddenInTree,
}

/// Resource ceilings and sandbox flags for one corpus run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SandboxLimits {
    /// Maximum resident memory in MiB (`1..=MAX_RSS_MIB`).
    pub max_rss_mib: u32,
    /// Maximum wall-clock timeout in seconds (`1..=MAX_TIMEOUT_SECS`).
    pub max_timeout_secs: u32,
    /// Maximum scratch disk in MiB (`1..=MAX_DISK_MIB`).
    pub max_disk_mib: u32,
    /// Must be `false` (offline execution only).
    pub network_enabled: bool,
    /// Must be `true` (binary cache mounted read-only).
    pub read_only_cache: bool,
}

/// Single validated entry in an external cross-OS app corpus manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CorpusEntrySpec<'a> {
    /// Manifest schema version (must equal `APP_CORPUS_SCHEMA_VERSION`).
    pub schema_version: u32,
    /// Stable lowercase app identifier (`[a-z0-9._-]`, `1..=64`).
    pub app_id: &'a str,
    /// OS ABI target family.
    pub os_abi: OsAbi,
    /// License class (must not be `ForbiddenInTree`).
    pub license: LicenseClass,
    /// Pinned 64-char lowercase hex SHA-256 of the binary archive.
    pub sha256_hex: &'a str,
    /// Absolute path strictly inside `CORPUS_CACHE_PREFIX`.
    pub cache_path: &'a str,
    /// True if filesystem probe identified a symlink at `cache_path`.
    pub is_symlink: bool,
    /// Sandbox execution limits.
    pub limits: SandboxLimits,
}

/// Return `true` when `digest` is exactly 64 lowercase ASCII hex digits.
#[must_use]
pub fn is_valid_sha256_hex(digest: &str) -> bool {
    digest.len() == SHA256_HEX_LEN
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Return `true` when `id` is a safe bounded identifier (`[a-z0-9._-]`).
#[must_use]
pub fn is_valid_app_id(id: &str) -> bool {
    if id.is_empty() || id.len() > MAX_APP_ID_LEN || id.starts_with('-') || id.starts_with('.') {
        return false;
    }
    if id.contains("..") {
        return false;
    }
    id.bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

/// Verify that `path` is strictly confined under `CORPUS_CACHE_PREFIX`.
///
/// Rejects prefix confusion (`app-corpus-evil`), `//`, `/./`, trailing `/.`,
/// `..`, backslashes, control/DEL bytes, and protected host roots.
#[must_use]
pub fn is_confined_corpus_path(path: &str) -> bool {
    if !path.starts_with(CORPUS_CACHE_PREFIX) || path.len() <= CORPUS_CACHE_PREFIX.len() {
        return false;
    }
    if path
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b'\\' || b == 0)
    {
        return false;
    }
    if path.contains("//") || path.contains("/./") || path.ends_with("/.") || path.ends_with('/') {
        return false;
    }
    for seg in path.split('/') {
        if seg == ".." || seg == "." {
            return false;
        }
    }
    true
}

/// Validate resource caps and offline read-only sandbox flags.
pub const fn validate_sandbox_limits(limits: SandboxLimits) -> Result<(), CorpusError> {
    if limits.network_enabled || !limits.read_only_cache {
        return Err(CorpusError::SandboxPolicyViolation);
    }
    if limits.max_rss_mib == 0
        || limits.max_rss_mib > MAX_RSS_MIB
        || limits.max_timeout_secs == 0
        || limits.max_timeout_secs > MAX_TIMEOUT_SECS
        || limits.max_disk_mib == 0
        || limits.max_disk_mib > MAX_DISK_MIB
    {
        return Err(CorpusError::InvalidResourceCap);
    }
    Ok(())
}

/// Validate a manifest batch size (`1..=MAX_CORPUS_APPS`).
pub const fn validate_manifest_count(count: usize) -> Result<(), CorpusError> {
    if count == 0 || count > MAX_CORPUS_APPS {
        Err(CorpusError::ManifestTooLarge)
    } else {
        Ok(())
    }
}

/// Fail-closed validation for one external cross-OS corpus manifest entry.
pub fn validate_corpus_entry(entry: CorpusEntrySpec<'_>) -> Result<(), CorpusError> {
    if entry.schema_version != APP_CORPUS_SCHEMA_VERSION {
        return Err(CorpusError::UnsupportedSchemaVersion);
    }
    if !is_valid_app_id(entry.app_id) {
        return Err(CorpusError::InvalidAppId);
    }
    if !is_valid_sha256_hex(entry.sha256_hex) {
        return Err(CorpusError::InvalidSha256);
    }
    if entry.license == LicenseClass::ForbiddenInTree {
        return Err(CorpusError::LicenseRejected);
    }
    if entry.is_symlink {
        return Err(CorpusError::SymlinkForbidden);
    }
    if !is_confined_corpus_path(entry.cache_path) {
        return Err(CorpusError::UnsafeSandboxPath);
    }
    validate_sandbox_limits(entry.limits)
}
