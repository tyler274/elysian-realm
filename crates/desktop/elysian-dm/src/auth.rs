//! Privilege-separated authentication-helper protocol and rate limiting (`DAB-3663`).

use std::fmt;

use crate::MAX_AUTH_ATTEMPTS;
use crate::config::UsersConfig;

/// Maximum consecutive backoff ticks enforced on repeated failed auth attempts.
pub const MAX_BACKOFF_TICKS: u64 = 300;

/// Maximum distinct usernames tracked simultaneously by [`AuthRateLimiter`].
pub const MAX_TRACKED_USERS: usize = 64;

/// Maximum accepted authentication token length in bytes.
pub const MAX_TOKEN_BYTES: usize = 256;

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
    diff == 0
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

/// Per-user bounded authentication failure tracker with exponential backoff.
#[derive(Debug, Default)]
pub struct AuthRateLimiter {
    entries: Vec<RateLimitEntry>,
}

impl AuthRateLimiter {
    /// Creates an empty rate limiter.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Checks whether `user` is currently locked out at `now_tick`.
    #[must_use]
    pub fn retry_after(&self, user: &str, now_tick: u64) -> u64 {
        self.entries
            .iter()
            .find(|e| e.user == user)
            .map_or(0, |e| e.locked_until_tick.saturating_sub(now_tick))
    }

    /// Records a failed attempt and returns `(remaining_before_lockout, retry_after_ticks)`.
    pub fn record_failure(&mut self, user: &str, now_tick: u64) -> (u32, u64) {
        if let Some(entry) = self.entries.iter_mut().find(|e| e.user == user) {
            entry.failures = entry.failures.saturating_add(1);
            let wait = backoff_ticks(entry.failures);
            entry.locked_until_tick = now_tick.saturating_add(wait);
            let remaining = MAX_AUTH_ATTEMPTS.saturating_sub(entry.failures);
            return (remaining, wait);
        }
        if self.entries.len() >= MAX_TRACKED_USERS {
            // Evict the entry with the lowest lockout expiry to keep memory strictly bounded.
            if let Some((idx, _)) = self
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.locked_until_tick)
            {
                self.entries.swap_remove(idx);
            }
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

    /// Clears failure counters for `user` after a successful authentication.
    pub fn record_success(&mut self, user: &str) {
        if let Some(pos) = self.entries.iter().position(|e| e.user == user) {
            self.entries.swap_remove(pos);
        }
    }
}

struct RegisteredCredential {
    user: String,
    token: Vec<u8>,
}

impl fmt::Debug for RegisteredCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisteredCredential")
            .field("user", &self.user)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

/// Privilege-separated helper authentication state with redacted `Debug` output.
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

    /// Registers or replaces the expected helper verification token for `user`.
    pub fn register_token(&mut self, user: &str, token: &[u8]) -> Result<(), AuthOutcome> {
        if !is_valid_username(user) || token.is_empty() || token.len() > MAX_TOKEN_BYTES {
            return Err(AuthOutcome::InvalidInput);
        }
        if let Some(cred) = self.credentials.iter_mut().find(|c| c.user == user) {
            cred.token.clear();
            cred.token.extend_from_slice(token);
            return Ok(());
        }
        if self.credentials.len() >= MAX_TRACKED_USERS {
            return Err(AuthOutcome::InvalidInput);
        }
        self.credentials.push(RegisteredCredential {
            user: user.to_owned(),
            token: token.to_vec(),
        });
        Ok(())
    }

    /// Verifies `user` and `token` using constant-time comparison and rate limiting.
    pub fn authenticate(&mut self, user: &str, token: &[u8], now_tick: u64) -> AuthOutcome {
        if !is_valid_username(user) || token.is_empty() || token.len() > MAX_TOKEN_BYTES {
            return AuthOutcome::InvalidInput;
        }
        let wait = self.limiter.retry_after(user, now_tick);
        if wait > 0 {
            return AuthOutcome::LockedOut {
                retry_after_ticks: wait,
            };
        }

        // Compare against a dummy zero slice when user is unknown so unknown users
        // still execute a constant-time comparison loop.
        let dummy = [0u8; 32];
        let (found, expected) = match self.credentials.iter().find(|c| c.user == user) {
            Some(cred) => (true, cred.token.as_slice()),
            None => (false, dummy.as_slice()),
        };
        let matched = constant_time_eq(expected, token) && found;
        if matched {
            self.limiter.record_success(user);
            if !self.launch_grants.iter().any(|u| u == user) {
                self.launch_grants.push(user.to_owned());
            }
            AuthOutcome::Accepted {
                user: user.to_owned(),
            }
        } else {
            let (remaining, retry_after_ticks) = self.limiter.record_failure(user, now_tick);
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
    fn constant_time_eq_and_debug_redaction() {
        assert!(constant_time_eq(b"secret-tok", b"secret-tok"));
        assert!(!constant_time_eq(b"secret-tok", b"secret-toX"));
        assert!(!constant_time_eq(b"short", b"longer"));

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
}
