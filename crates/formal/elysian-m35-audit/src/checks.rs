// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Consolidated adversarial security checks across Milestone M35 (`94A`-`94D`).

/// Maximum concurrent CI jobs on one L1 host (`94A`).
pub const MAX_CONCURRENT_JOBS: u16 = 8;
/// Maximum CI job wall-clock timeout in seconds (`94A`).
pub const MAX_JOB_TIMEOUT_SECS: u32 = 7_200;
/// Maximum link flaps tolerated before fail-closed fencing (`94B`).
pub const MAX_LINK_FLAPS: u32 = 8;
/// Full pass ratio in basis points (`94B`).
pub const FULL_PASS_BPS: u32 = 10_000;
/// Maximum crates.io burst size (`94C`).
pub const MAX_BURST_SIZE: usize = 5;
/// Maximum clamped HTTP 429 `retry-after` delay in seconds (`94C`).
pub const MAX_RETRY_AFTER_SECS: u64 = 3_600;
/// Maximum cargo stderr scanned without truncation (`94C`, 1 MiB).
pub const MAX_STDERR_SCAN_BYTES: usize = 1_048_576;
/// Minimum accepted `CARGO_REGISTRY_TOKEN` length (`94C`).
pub const MIN_TOKEN_LEN: usize = 8;
/// Maximum accepted `CARGO_REGISTRY_TOKEN` length (`94C`).
pub const MAX_TOKEN_LEN: usize = 256;
/// Maximum valid EFI boot slot index (`94D`).
pub const MAX_BOOT_SLOT: u16 = 255;
/// Maximum valid ZFS `org.elysian:gen` counter (`94D`).
pub const MAX_ZFS_GEN: u64 = 1_000_000;

/// Strict `agents/elysian/ci` confinement check (closes `ci-evil` bypass).
#[must_use]
pub fn check_ci_dataset_strict(ds: &str) -> bool {
    const PREFIX: &str = "agents/elysian/ci";
    let scoped = ds == PREFIX
        || (ds.starts_with("agents/elysian/ci/") && ds.len() > "agents/elysian/ci/".len());
    scoped
        && ds.len() <= 256
        && !ds.contains("..")
        && !ds.contains("//")
        && ds
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
}

/// Strict `roCachePaths` check blocking traversal, `//`, root, host secrets, and NVMe/SD nodes.
#[must_use]
pub fn check_ci_ro_cache_path_safe(path: &str) -> bool {
    if path.is_empty()
        || path.len() > 256
        || !path.starts_with('/')
        || path == "/"
        || path.contains("..")
        || path.contains("//")
        || path.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return false;
    }
    const FORBIDDEN: &[&str] = &[
        "/boot",
        "/var/lib/sbctl",
        "/etc/nixos",
        "/rpool",
        "/tmp",
        "/dev/nvme",
        "/dev/sd",
    ];
    for &bad in FORBIDDEN {
        if path.starts_with(bad) {
            return false;
        }
    }
    true
}

/// Fail-closed OOM quota check: `quota == 0` or `used > quota` or `> 95%` fails closed.
#[inline]
#[must_use]
pub const fn check_oom_quota_fail_closed(used_bytes: u64, quota_bytes: u64) -> bool {
    if quota_bytes == 0 || used_bytes > quota_bytes {
        return false;
    }
    let pct = ((used_bytes as u128 * 100u128) / quota_bytes as u128) as u32;
    pct <= 95
}

/// Returns `true` only when link-flap count remains within `MAX_LINK_FLAPS`.
#[inline]
#[must_use]
pub const fn check_link_flap_fenced(flaps: u32) -> bool {
    flaps <= MAX_LINK_FLAPS
}

/// Enforces monotonic non-regression against a soaked baseline.
#[inline]
#[must_use]
pub const fn check_soak_non_regressing(
    base_pass: u32,
    cand_pass: u32,
    base_bps: u32,
    cand_bps: u32,
) -> bool {
    cand_pass >= base_pass && cand_bps >= base_bps && cand_bps <= FULL_PASS_BPS
}

/// Checks crates.io burst sizing and clamped `retry-after` bounds.
#[inline]
#[must_use]
pub const fn check_burst_and_retry_safe(burst_size: usize, retry_secs: u64) -> bool {
    burst_size >= 1
        && burst_size <= MAX_BURST_SIZE
        && retry_secs >= 1
        && retry_secs <= MAX_RETRY_AFTER_SECS
}

/// Checks `CARGO_REGISTRY_TOKEN` length and printable non-whitespace ASCII strictly in memory.
#[must_use]
pub fn check_in_memory_token_safe(token: &str) -> bool {
    let bytes = token.as_bytes();
    bytes.len() >= MIN_TOKEN_LEN
        && bytes.len() <= MAX_TOKEN_LEN
        && bytes.iter().all(|&b| (0x21..=0x7E).contains(&b))
}

/// Case-insensitive pool denylist check closing `M35-4` (`"RPOOL"` bypass).
#[must_use]
pub fn check_cutover_pool_ci_safe(pool: &str) -> bool {
    if pool.is_empty() || pool.len() > 64 || pool.contains("..") {
        return false;
    }
    let is_alnum_pool = pool
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
    if !is_alnum_pool {
        return false;
    }
    !pool.to_ascii_lowercase().contains("rpool")
}

/// Checks single-shot `BootNext` dry-run and fallback-slot preservation.
#[inline]
#[must_use]
pub const fn check_bootnext_dry_run_safe(
    dry_run: bool,
    single_shot: bool,
    preserves_fallback: bool,
    target_slot: u16,
    fallback_slot: u16,
) -> bool {
    dry_run
        && single_shot
        && preserves_fallback
        && target_slot <= MAX_BOOT_SLOT
        && fallback_slot <= MAX_BOOT_SLOT
        && target_slot != fallback_slot
}

/// Checks PK/KEK/db enrollment, signed UKI, and PCR-bound TPM2 quote.
#[inline]
#[must_use]
pub const fn check_secure_boot_and_quote_safe(
    pk: bool,
    kek: bool,
    db: bool,
    uki_signed: bool,
    tpm_quote_ok: bool,
) -> bool {
    pk && kek && db && uki_signed && tpm_quote_ok
}

/// Checks both `active_gen` and `target_gen` are bounded (closing `M35-4`).
#[inline]
#[must_use]
pub const fn check_zfs_gen_both_bounded(
    ashift_12: bool,
    snapshot_present: bool,
    active_gen: u64,
    target_gen: u64,
) -> bool {
    ashift_12
        && snapshot_present
        && active_gen >= 1
        && active_gen <= MAX_ZFS_GEN
        && target_gen >= 1
        && target_gen <= MAX_ZFS_GEN
        && target_gen != active_gen
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_all_m35_security_boundaries() {
        assert!(check_ci_dataset_strict("agents/elysian/ci"));
        assert!(check_ci_dataset_strict("agents/elysian/ci/jobs/j1"));
        assert!(!check_ci_dataset_strict("agents/elysian/ci-evil"));
        assert!(!check_ci_dataset_strict("agents/elysian/ci/../rpool"));

        assert!(check_ci_ro_cache_path_safe("/nix/store"));
        assert!(!check_ci_ro_cache_path_safe(
            "/agents/elysian/../../var/lib/sbctl"
        ));
        assert!(!check_ci_ro_cache_path_safe("//boot"));
        assert!(!check_ci_ro_cache_path_safe("/dev/nvme0n1"));

        assert!(check_oom_quota_fail_closed(80, 100));
        assert!(!check_oom_quota_fail_closed(96, 100));
        assert!(!check_oom_quota_fail_closed(0, 0));
        assert!(check_link_flap_fenced(8));
        assert!(!check_link_flap_fenced(9));
        assert!(check_soak_non_regressing(6, 6, 10_000, 10_000));
        assert!(!check_soak_non_regressing(6, 5, 10_000, 10_000));

        assert!(check_burst_and_retry_safe(5, 60));
        assert!(!check_burst_and_retry_safe(6, 60));
        assert!(!check_burst_and_retry_safe(5, 0));
        assert!(check_in_memory_token_safe("synthetic-token-123"));
        assert!(!check_in_memory_token_safe("bad token"));

        assert!(check_cutover_pool_ci_safe("elysia_pool"));
        assert!(!check_cutover_pool_ci_safe("rpool"));
        assert!(!check_cutover_pool_ci_safe("RPOOL"));
        assert!(check_bootnext_dry_run_safe(true, true, true, 2, 1));
        assert!(!check_bootnext_dry_run_safe(false, true, true, 2, 1));
        assert!(!check_bootnext_dry_run_safe(true, true, true, 1, 1));
        assert!(check_secure_boot_and_quote_safe(
            true, true, true, true, true
        ));
        assert!(!check_secure_boot_and_quote_safe(
            true, true, true, false, true
        ));
        assert!(check_zfs_gen_both_bounded(true, true, 1, 2));
        assert!(!check_zfs_gen_both_bounded(true, true, MAX_ZFS_GEN + 1, 2));
    }
}
