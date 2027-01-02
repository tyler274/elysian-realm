//! Privilege-separated authentication-helper protocol and rate limiting (`DAB-3663`).

use std::fmt;
use std::hint::black_box;
use std::sync::atomic::{Ordering, compiler_fence};

use crate::MAX_AUTH_ATTEMPTS;
use crate::config::UsersConfig;

/// Maximum consecutive backoff ticks enforced on repeated failed auth attempts.
pub const MAX_BACKOFF_TICKS: u64 = 300;

/// Maximum distinct usernames tracked simultaneously per bucket by [`AuthRateLimiter`].
pub const MAX_TRACKED_USERS: usize = 64;

/// Maximum global consecutive unknown-user failures before global unknown backoff activates.
pub const MAX_UNKNOWN_GLOBAL_ATTEMPTS: u32 = MAX_AUTH_ATTEMPTS * 4;

/// Maximum accepted authentication token length in bytes.
pub const MAX_TOKEN_BYTES: usize = 256;

/// Fixed width in bytes of normalized credential digests (`M65-7`).
pub const TOKEN_DIGEST_BYTES: usize = 32;

const SHA256_H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Overwrites `buf` with zeroes using a `SeqCst` compiler fence and `black_box`
/// hint so clearing is not elided under optimization while remaining safe Rust (`M65-4`).
pub fn zeroize_bytes(buf: &mut [u8]) {
    buf.fill(0);
    compiler_fence(Ordering::SeqCst);
    let _ = black_box(buf);
}

/// Computes a standard FIPS 180-4 SHA-256 digest over domain-separated `(salt, input)`
/// so credential comparisons operate on uniform 32-byte digests without retaining
/// plaintext tokens on the heap (`M65-4`, `M65-7`).
///
/// Production deployments must still delegate primary password verification to a
/// dedicated salted-hash/PAM auth helper subprocess.
#[must_use]
pub fn keyed_token_digest(salt: &[u8], token: &[u8]) -> [u8; TOKEN_DIGEST_BYTES] {
    let mut msg = Vec::with_capacity(salt.len() + 1 + token.len() + 72);
    msg.extend_from_slice(b"elysian-dm-tok-v1\0");
    msg.extend_from_slice(&(salt.len() as u64).to_be_bytes());
    msg.extend_from_slice(salt);
    msg.extend_from_slice(&(token.len() as u64).to_be_bytes());
    msg.extend_from_slice(token);

    let bit_len = (msg.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut h = SHA256_H0;
    let mut w = [0u32; 64];
    for chunk in msg.chunks_exact(64) {
        for (idx, word) in w.iter_mut().take(16).enumerate() {
            let base = idx * 4;
            *word = u32::from_be_bytes([
                chunk[base],
                chunk[base + 1],
                chunk[base + 2],
                chunk[base + 3],
            ]);
        }
        for idx in 16..64 {
            let s0 =
                w[idx - 15].rotate_right(7) ^ w[idx - 15].rotate_right(18) ^ (w[idx - 15] >> 3);
            let s1 = w[idx - 2].rotate_right(17) ^ w[idx - 2].rotate_right(19) ^ (w[idx - 2] >> 10);
            w[idx] = w[idx - 16]
                .wrapping_add(s0)
                .wrapping_add(w[idx - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for (&k_word, &w_word) in SHA256_K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k_word)
                .wrapping_add(w_word);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    zeroize_bytes(&mut msg);
    for word in &mut w {
        *word = 0;
    }
    compiler_fence(Ordering::SeqCst);
    let _ = black_box(&w);

    let mut out = [0u8; TOKEN_DIGEST_BYTES];
    for (word, slot) in h.iter().zip(out.chunks_exact_mut(4)) {
        slot.copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Constant-time comparison over fixed 32-byte digests with `black_box` barrier (`M65-7`).
#[must_use]
pub fn constant_time_eq_fixed(a: &[u8; TOKEN_DIGEST_BYTES], b: &[u8; TOKEN_DIGEST_BYTES]) -> bool {
    let mut diff = 0u8;
    for (&ab, &bb) in a.iter().zip(b.iter()) {
        diff |= ab ^ bb;
    }
    black_box(diff) == 0
}

/// Constant-time byte-slice equality comparison without early exit.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff: usize = a.len() ^ b.len();
    let max_len = if a.len() > b.len() { a.len() } else { b.len() };
    let mut idx = 0usize;
    while idx < max_len {
        let ab = if idx < a.len() { a[idx] } else { 0 };
        let bb = if idx < b.len() { b[idx] } else { 0 };
        diff |= usize::from(ab ^ bb);
        idx += 1;
    }
    black_box(diff) == 0
}

/// Validates a POSIX-portable login username (`[a-z_][a-z0-9_-]{0,31}`).
#[must_use]
pub fn is_valid_username(user: &str) -> bool {
    let bytes = user.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first == b'_') {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
}

/// Returns `true` when `uid` falls within `min_uid..=max_uid` with `min_uid <= max_uid`.
#[must_use]
pub const fn uid_in_range(uid: u32, min_uid: u32, max_uid: u32) -> bool {
    min_uid <= max_uid && uid >= min_uid && uid <= max_uid
}

/// Computes bounded exponential lockout duration (in monotonic ticks) for `failures`.
#[must_use]
pub const fn backoff_ticks(failures: u32) -> u64 {
    if failures < MAX_AUTH_ATTEMPTS {
        return 0;
    }
    let exponent = failures.saturating_sub(MAX_AUTH_ATTEMPTS);
    let capped_exp = if exponent > 16 { 16 } else { exponent };
    let raw = 1u64 << capped_exp;
    if raw > MAX_BACKOFF_TICKS {
        MAX_BACKOFF_TICKS
    } else {
        raw
    }
}

/// Returns `true` when a rate-limit entry is expired and safe to evict (`M65-1`).
#[must_use]
pub const fn can_evict_entry(locked_until_tick: u64, now_tick: u64) -> bool {
    locked_until_tick <= now_tick
}

/// User metadata exposed by `elysian-dm` `list-users`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserEntry {
    /// Login username.
    pub name: String,
    /// Numeric user id.
    pub uid: u32,
    /// Primary group id.
    pub gid: u32,
    /// Home directory path.
    pub home: String,
    /// Login shell path.
    pub shell: String,
}

/// Filters `users` according to `[Users]` configuration bounds and hide lists.
#[must_use]
pub fn filter_users<'a>(users: &'a [UserEntry], cfg: &UsersConfig) -> Vec<&'a UserEntry> {
    users
        .iter()
        .filter(|u| {
            uid_in_range(u.uid, cfg.minimum_uid, cfg.maximum_uid)
                && !cfg.hide_users.iter().any(|h| h == &u.name)
                && !cfg.hide_shells.iter().any(|h| h == &u.shell)
        })
        .collect()
}

/// Result returned by [`AuthProtocolState::authenticate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthOutcome {
    /// Helper accepted the credential and issued a one-shot session launch grant.
    Accepted {
        /// Authenticated username.
        user: String,
    },
    /// Credential was rejected; caller may retry while attempts remain.
    Rejected {
        /// Attempts left before lockout activates.
        remaining_attempts: u32,
    },
    /// User is temporarily locked out after repeated failures.
    LockedOut {
        /// Remaining monotonic ticks until retry is allowed.
        retry_after_ticks: u64,
    },
    /// Username or token violated structural bounds.
    InvalidInput,
}

#[derive(Clone, Debug)]
struct RateLimitEntry {
    user: String,
    failures: u32,
    locked_until_tick: u64,
}

/// Per-user bounded authentication failure tracker partitioning known and unknown
/// usernames so unknown-user floods can never evict active known-user lockouts (`M65-1`).
#[derive(Debug, Default)]
pub struct AuthRateLimiter {
    entries: Vec<RateLimitEntry>,
    unknown_entries: Vec<RateLimitEntry>,
    unknown_global_failures: u32,
    unknown_global_locked_until: u64,
}

impl AuthRateLimiter {
    /// Creates an empty partitioned rate limiter.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            unknown_entries: Vec::new(),
            unknown_global_failures: 0,
            unknown_global_locked_until: 0,
        }
    }

    /// Checks whether a known user is currently locked out at `now_tick`.
    #[must_use]
    pub fn retry_after(&self, user: &str, now_tick: u64) -> u64 {
        self.retry_after_for(user, true, now_tick)
    }

    /// Checks whether `user` (partitioned by `is_known`) is currently locked out at `now_tick`.
    #[must_use]
    pub fn retry_after_for(&self, user: &str, is_known: bool, now_tick: u64) -> u64 {
        if is_known {
            self.entries
                .iter()
                .find(|e| e.user == user)
                .map_or(0, |e| e.locked_until_tick.saturating_sub(now_tick))
        } else {
            let per_user = self
                .unknown_entries
                .iter()
                .find(|e| e.user == user)
                .map_or(0, |e| e.locked_until_tick.saturating_sub(now_tick));
            let global = self.unknown_global_locked_until.saturating_sub(now_tick);
            per_user.max(global)
        }
    }

    /// Records a failure for a known user and returns `(remaining_before_lockout, retry_after_ticks)`.
    pub fn record_failure(&mut self, user: &str, now_tick: u64) -> (u32, u64) {
        self.record_failure_for(user, true, now_tick)
    }

    /// Records a failure in the partitioned known or unknown bucket (`M65-1`).
    pub fn record_failure_for(&mut self, user: &str, is_known: bool, now_tick: u64) -> (u32, u64) {
        if !is_known {
            return self.record_unknown_failure(user, now_tick);
        }
        if let Some(entry) = self.entries.iter_mut().find(|e| e.user == user) {
            entry.failures = entry.failures.saturating_add(1);
            let wait = backoff_ticks(entry.failures);
            entry.locked_until_tick = now_tick.saturating_add(wait);
            let remaining = MAX_AUTH_ATTEMPTS.saturating_sub(entry.failures);
            return (remaining, wait);
        }
        if self.entries.len() >= MAX_TRACKED_USERS {
            // Evict only expired entries (preferring unlocked expired entries first).
            // Never evict an actively locked known account.
            let evict_idx = self
                .entries
                .iter()
                .enumerate()
                .filter(|(_, e)| {
                    can_evict_entry(e.locked_until_tick, now_tick) && e.failures < MAX_AUTH_ATTEMPTS
                })
                .min_by_key(|(_, e)| e.locked_until_tick)
                .map(|(i, _)| i)
                .or_else(|| {
                    self.entries
                        .iter()
                        .enumerate()
                        .filter(|(_, e)| can_evict_entry(e.locked_until_tick, now_tick))
                        .min_by_key(|(_, e)| e.locked_until_tick)
                        .map(|(i, _)| i)
                });
            let Some(idx) = evict_idx else {
                // All tracked known accounts are actively locked; fail closed.
                return (0, backoff_ticks(MAX_AUTH_ATTEMPTS));
            };
            self.entries.swap_remove(idx);
        }
        let failures = 1u32;
        let wait = backoff_ticks(failures);
        self.entries.push(RateLimitEntry {
            user: user.to_owned(),
            failures,
            locked_until_tick: now_tick.saturating_add(wait),
        });
        (MAX_AUTH_ATTEMPTS.saturating_sub(failures), wait)
    }

    fn record_unknown_failure(&mut self, user: &str, now_tick: u64) -> (u32, u64) {
        self.unknown_global_failures = self.unknown_global_failures.saturating_add(1);
        let global_wait = if self.unknown_global_failures >= MAX_UNKNOWN_GLOBAL_ATTEMPTS {
            let scaled = (self.unknown_global_failures - MAX_UNKNOWN_GLOBAL_ATTEMPTS)
                .saturating_add(MAX_AUTH_ATTEMPTS);
            let wait = backoff_ticks(scaled);
            self.unknown_global_locked_until = now_tick.saturating_add(wait);
            wait
        } else {
            0
        };

        let (per_remaining, per_wait) =
            if let Some(entry) = self.unknown_entries.iter_mut().find(|e| e.user == user) {
                entry.failures = entry.failures.saturating_add(1);
                let wait = backoff_ticks(entry.failures);
                entry.locked_until_tick = now_tick.saturating_add(wait);
                (MAX_AUTH_ATTEMPTS.saturating_sub(entry.failures), wait)
            } else {
                if self.unknown_entries.len() >= MAX_TRACKED_USERS
                    && let Some((idx, _)) = self
                        .unknown_entries
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, e)| e.locked_until_tick)
                {
                    self.unknown_entries.swap_remove(idx);
                }
                let failures = 1u32;
                let wait = backoff_ticks(failures);
                self.unknown_entries.push(RateLimitEntry {
                    user: user.to_owned(),
                    failures,
                    locked_until_tick: now_tick.saturating_add(wait),
                });
                (MAX_AUTH_ATTEMPTS.saturating_sub(failures), wait)
            };

        let effective_wait = per_wait.max(global_wait);
        let effective_remaining = if effective_wait > 0 { 0 } else { per_remaining };
        (effective_remaining, effective_wait)
    }

    /// Clears failure counters for `user` after a successful authentication.
    pub fn record_success(&mut self, user: &str) {
        if let Some(pos) = self.entries.iter().position(|e| e.user == user) {
            self.entries.swap_remove(pos);
        }
    }
}

struct RegisteredCredential {
    user: String,
    digest: [u8; TOKEN_DIGEST_BYTES],
}

impl Drop for RegisteredCredential {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.digest);
    }
}

impl fmt::Debug for RegisteredCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisteredCredential")
            .field("user", &self.user)
            .field("digest", &"[REDACTED]")
            .finish()
    }
}

/// Privilege-separated helper authentication state with redacted `Debug` output
/// and zeroized credential digests (`M65-4`, `M65-7`).
pub struct AuthProtocolState {
    credentials: Vec<RegisteredCredential>,
    launch_grants: Vec<String>,
    limiter: AuthRateLimiter,
}

impl fmt::Debug for AuthProtocolState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthProtocolState")
            .field("credential_count", &self.credentials.len())
            .field("pending_grants", &self.launch_grants.len())
            .field("limiter", &self.limiter)
            .finish()
    }
}

impl Default for AuthProtocolState {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthProtocolState {
    /// Creates an empty authentication state with no registered helper tokens.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            credentials: Vec::new(),
            launch_grants: Vec::new(),
            limiter: AuthRateLimiter::new(),
        }
    }

    /// Registers or replaces the expected helper verification token digest for `user`.
    pub fn register_token(&mut self, user: &str, token: &[u8]) -> Result<(), AuthOutcome> {
        if !is_valid_username(user) || token.is_empty() || token.len() > MAX_TOKEN_BYTES {
            return Err(AuthOutcome::InvalidInput);
        }
        let digest = keyed_token_digest(user.as_bytes(), token);
        if let Some(cred) = self.credentials.iter_mut().find(|c| c.user == user) {
            zeroize_bytes(&mut cred.digest);
            cred.digest = digest;
            return Ok(());
        }
        if self.credentials.len() >= MAX_TRACKED_USERS {
            return Err(AuthOutcome::InvalidInput);
        }
        self.credentials.push(RegisteredCredential {
            user: user.to_owned(),
            digest,
        });
        Ok(())
    }

    /// Verifies `user` and `token` using fixed-width digest comparison and partitioned rate limiting.
    pub fn authenticate(&mut self, user: &str, token: &[u8], now_tick: u64) -> AuthOutcome {
        if !is_valid_username(user) || token.is_empty() || token.len() > MAX_TOKEN_BYTES {
            return AuthOutcome::InvalidInput;
        }
        let candidate_digest = keyed_token_digest(user.as_bytes(), token);
        let dummy = [0u8; TOKEN_DIGEST_BYTES];
        let (found, expected_digest) = match self.credentials.iter().find(|c| c.user == user) {
            Some(cred) => (true, &cred.digest),
            None => (false, &dummy),
        };
        let wait = self.limiter.retry_after_for(user, found, now_tick);
        if wait > 0 {
            let mut wipe = candidate_digest;
            zeroize_bytes(&mut wipe);
            return AuthOutcome::LockedOut {
                retry_after_ticks: wait,
            };
        }

        let matched = constant_time_eq_fixed(expected_digest, &candidate_digest) && found;
        let mut wipe = candidate_digest;
        zeroize_bytes(&mut wipe);

        if matched {
            self.limiter.record_success(user);
            if !self.launch_grants.iter().any(|u| u == user) {
                self.launch_grants.push(user.to_owned());
            }
            AuthOutcome::Accepted {
                user: user.to_owned(),
            }
        } else {
            let (remaining, retry_after_ticks) =
                self.limiter.record_failure_for(user, found, now_tick);
            if retry_after_ticks > 0 {
                AuthOutcome::LockedOut { retry_after_ticks }
            } else {
                AuthOutcome::Rejected {
                    remaining_attempts: remaining,
                }
            }
        }
    }

    /// Consumes a one-shot session launch grant issued by [`Self::authenticate`].
    #[must_use]
    pub fn consume_launch_grant(&mut self, user: &str) -> bool {
        if let Some(pos) = self.launch_grants.iter().position(|u| u == user) {
            self.launch_grants.swap_remove(pos);
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_eq_sha256_and_debug_redaction() {
        assert!(constant_time_eq(b"secret-tok", b"secret-tok"));
        assert!(!constant_time_eq(b"secret-tok", b"secret-toX"));
        assert!(!constant_time_eq(b"short", b"longer"));

        let d1 = keyed_token_digest(b"alice", b"super-secret-value");
        let d2 = keyed_token_digest(b"alice", b"super-secret-value");
        let d3 = keyed_token_digest(b"bob", b"super-secret-value");
        assert!(constant_time_eq_fixed(&d1, &d2));
        assert!(!constant_time_eq_fixed(&d1, &d3));

        let mut buf = [0xAAu8; 16];
        zeroize_bytes(&mut buf);
        assert_eq!(buf, [0u8; 16]);

        let mut auth = AuthProtocolState::new();
        auth.register_token("alice", b"super-secret-value")
            .expect("register");
        let dbg = format!("{auth:?}");
        assert!(!dbg.contains("super-secret-value"));
    }

    #[test]
    fn rate_limiter_locks_out_and_grant_is_one_shot() {
        let mut auth = AuthProtocolState::new();
        auth.register_token("alice", b"tok-12345")
            .expect("register");

        for attempt in 1..MAX_AUTH_ATTEMPTS {
            let out = auth.authenticate("alice", b"wrong", 10);
            assert_eq!(
                out,
                AuthOutcome::Rejected {
                    remaining_attempts: MAX_AUTH_ATTEMPTS - attempt,
                }
            );
        }
        assert_eq!(
            auth.authenticate("alice", b"wrong", 10),
            AuthOutcome::LockedOut {
                retry_after_ticks: 1,
            }
        );
        // Even correct token is rejected during active lockout.
        assert!(matches!(
            auth.authenticate("alice", b"tok-12345", 10),
            AuthOutcome::LockedOut { .. }
        ));
        // After lockout expires, valid token succeeds and grants one-shot launch.
        assert_eq!(
            auth.authenticate("alice", b"tok-12345", 12),
            AuthOutcome::Accepted {
                user: "alice".to_owned(),
            }
        );
        assert!(auth.consume_launch_grant("alice"));
        assert!(!auth.consume_launch_grant("alice"));
    }

    #[test]
    fn unknown_user_flood_cannot_evict_locked_known_user() {
        let mut auth = AuthProtocolState::new();
        auth.register_token("alice", b"tok-12345")
            .expect("register");

        // Lock alice.
        for _ in 0..MAX_AUTH_ATTEMPTS {
            let _ = auth.authenticate("alice", b"wrong", 10);
        }
        assert!(matches!(
            auth.authenticate("alice", b"tok-12345", 10),
            AuthOutcome::LockedOut { .. }
        ));

        // Flood with 80 distinct unknown usernames (> MAX_TRACKED_USERS).
        for idx in 0..80 {
            let uname = format!("unk{idx}");
            let _ = auth.authenticate(&uname, b"guess", 10);
        }

        // Alice MUST remain locked out even with her valid token.
        assert!(matches!(
            auth.authenticate("alice", b"tok-12345", 10),
            AuthOutcome::LockedOut { .. }
        ));
        // Global unknown lockout must also be active.
        assert!(matches!(
            auth.authenticate("fresh_unknown", b"guess", 10),
            AuthOutcome::LockedOut { .. }
        ));
    }

    #[test]
    fn known_bucket_never_evicts_actively_locked_accounts() {
        let mut limiter = AuthRateLimiter::new();
        for idx in 0..MAX_TRACKED_USERS {
            let uname = format!("u{idx}");
            for _ in 0..MAX_AUTH_ATTEMPTS {
                let _ = limiter.record_failure(&uname, 100);
            }
        }
        // All 64 slots actively locked at tick 100; new user must fail closed
        // without evicting u0.
        let (rem, wait) = limiter.record_failure("overflow_user", 100);
        assert_eq!(rem, 0);
        assert!(wait >= 1);
        assert!(limiter.retry_after("u0", 100) >= 1);
    }
}
