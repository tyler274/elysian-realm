//! Isolated clean-cache `ANTT_CACHE_DIR` validator.

use crate::AnttError;

/// Maximum byte length accepted for `ANTT_CACHE_DIR`.
pub const MAX_CACHE_PATH_BYTES: usize = 512;
/// Maximum allowed cache disk quota (16 GiB).
pub const MAX_CACHE_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// Maximum allowed concurrent `antt-core` jobs.
pub const MAX_CONCURRENT_JOBS: u32 = 64;

/// Denied shared, untrusted, or protected path prefixes (checked case-insensitively
/// on directory segment boundaries).
const DENIED_ROOTS: [&str; 10] = [
    "/tmp",
    "/var/tmp",
    "/boot",
    "/dev",
    "/etc",
    "/proc",
    "/sys",
    "/rpool",
    "/var/lib/sbctl",
    "/home",
];

/// Validated clean-cache execution configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheConfig {
    /// Dedicated absolute cache directory path (`ANTT_CACHE_DIR`).
    pub cache_dir: String,
    /// Hard upper bound on cache storage in bytes.
    pub max_cache_bytes: u64,
    /// Maximum concurrent checker jobs.
    pub max_jobs: u32,
    /// Whether network access is strictly forbidden during proof checks.
    pub offline_only: bool,
}

/// Validates that `path` is a safe, isolated absolute cache directory outside
/// shared/untrusted/protected roots.
pub fn validate_isolated_cache_dir(path: &str) -> Result<(), AnttError> {
    if path.is_empty() || path.len() > MAX_CACHE_PATH_BYTES {
        return Err(AnttError::UnsafePath("cache path length out of bounds"));
    }
    if path == "/" || !path.starts_with('/') {
        return Err(AnttError::UnsafePath(
            "cache path must be a non-root absolute path",
        ));
    }
    if path.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\') {
        return Err(AnttError::UnsafePath("cache path contains forbidden byte"));
    }
    if path.contains("//") {
        return Err(AnttError::UnsafePath("cache path contains empty segment"));
    }
    for seg in path[1..].split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(AnttError::UnsafePath(
                "cache path contains traversal or trailing separator",
            ));
        }
    }
    let low = path.to_ascii_lowercase();
    for root in DENIED_ROOTS {
        if low == root
            || low
                .strip_prefix(root)
                .is_some_and(|rest| rest.starts_with('/'))
        {
            return Err(AnttError::UnsafePath(
                "cache path targets denied shared or protected root",
            ));
        }
    }
    Ok(())
}

/// Validates all fields of a [`CacheConfig`] before launching `antt-core`.
pub fn validate_cache_config(cfg: &CacheConfig) -> Result<(), AnttError> {
    validate_isolated_cache_dir(&cfg.cache_dir)?;
    if cfg.max_cache_bytes == 0 || cfg.max_cache_bytes > MAX_CACHE_BYTES {
        return Err(AnttError::LimitExceeded(
            "max_cache_bytes must be within 1..=16 GiB",
        ));
    }
    if cfg.max_jobs == 0 || cfg.max_jobs > MAX_CONCURRENT_JOBS {
        return Err(AnttError::LimitExceeded("max_jobs must be within 1..=64"));
    }
    if !cfg.offline_only {
        return Err(AnttError::InvalidProject(
            "clean-cache verification requires offline_only = true",
        ));
    }
    Ok(())
}
