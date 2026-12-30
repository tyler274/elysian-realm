// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Regression checks closing non-blocking findings from M33-M35 audits
//! (`#5708` case-insensitive `rpool` + `active_gen`, `#5676` word-bounded 429).

/// Maximum ZFS `org.elysian:gen` generation accepted by cutover pre-flight.
pub const MAX_ZFS_GEN: u64 = 1_000_000;

/// Case-insensitive M28.6 pool allowlist check closing `#5708` (`RPOOL` bypass).
#[must_use]
pub fn is_pool_allowed_ci(pool: &str) -> bool {
    if pool.is_empty() || pool.len() > 64 || pool.contains("..") {
        return false;
    }
    if !pool
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return false;
    }
    let lower: alloc::vec::Vec<u8> = pool.bytes().map(|b| b.to_ascii_lowercase()).collect();
    !lower.windows(5).any(|w| w == b"rpool")
}

/// Checks both `active_gen` and `target_gen` are non-zero, distinct, and `<= MAX_ZFS_GEN`.
#[inline]
#[must_use]
pub const fn is_zfs_gens_bounded(active_gen: u64, target_gen: u64) -> bool {
    active_gen > 0
        && active_gen <= MAX_ZFS_GEN
        && target_gen > 0
        && target_gen <= MAX_ZFS_GEN
        && active_gen != target_gen
}

/// Checks HTTP 429 status context without matching unrelated substrings like `line 429`.
#[must_use]
pub fn is_http_429_status(stderr_line: &str) -> bool {
    let lower: alloc::vec::Vec<u8> = stderr_line
        .bytes()
        .map(|b| b.to_ascii_lowercase())
        .collect();
    let has_http_ctx = lower.windows(4).any(|w| w == b"http")
        || lower.windows(6).any(|w| w == b"status")
        || lower.windows(10).any(|w| w == b"rate limit")
        || lower.windows(17).any(|w| w == b"too many requests");
    if !has_http_ctx {
        return false;
    }
    lower.windows(3).enumerate().any(|(i, w)| {
        w == b"429"
            && (i == 0 || !lower[i - 1].is_ascii_alphanumeric())
            && (i + 3 == lower.len() || !lower[i + 3].is_ascii_alphanumeric())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardening_closure_regressions() {
        assert!(!is_pool_allowed_ci("RPOOL"));
        assert!(!is_pool_allowed_ci("my_Rpool_1"));
        assert!(is_pool_allowed_ci("elysia-data"));
        assert!(is_zfs_gens_bounded(1, 2));
        assert!(!is_zfs_gens_bounded(MAX_ZFS_GEN + 1, 2));
        assert!(!is_zfs_gens_bounded(5, 5));
        assert!(is_http_429_status("HTTP 429 Too Many Requests"));
        assert!(!is_http_429_status("error[E0429]: unrelated at line 429"));
    }
}
