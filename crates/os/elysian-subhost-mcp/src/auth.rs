//! Constant-time bearer authentication, strict monotonic anti-replay nonces,
//! and lock-free absorbing kill-switch fence (`DAB-1477`).

use alloc::vec::Vec;
#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::protocol::BridgeError;

/// Minimum allowed bearer token byte length.
pub const MIN_TOKEN_LEN: usize = 32;
/// Maximum allowed bearer token byte length.
pub const MAX_TOKEN_LEN: usize = 128;
/// Maximum concurrent active MCP sessions allowed by [`BridgeKillSwitch`].
pub const MAX_CONCURRENT_SESSIONS: u64 = 16;
/// Absorbing kill-switch bit packed into the MSB of [`BridgeKillSwitch`].
pub const KILL_BIT: u64 = 1 << 63;

const ACTIVE_MASK: u64 = !KILL_BIT;

/// Constant-time byte-slice equality comparison (`CWE-208`).
#[must_use]
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    let len_diff = (a.len() ^ b.len()) as u64;
    let max_len = if a.len() >= b.len() { a.len() } else { b.len() };
    let mut diff: u8 = 0;
    let mut i = 0usize;
    while i < max_len {
        let x = if i < a.len() { a[i] } else { 0 };
        let y = if i < b.len() { b[i] } else { 0 };
        diff |= x ^ y;
        i += 1;
    }
    len_diff == 0 && diff == 0
}

/// Authenticated bridge session enforcing token bounds and monotonic nonces.
pub struct AuthSession {
    expected_token: Vec<u8>,
    last_nonce: u64,
}

impl AuthSession {
    /// Creates a new authenticated session for a caller-supplied bearer token.
    pub fn new(expected_token: &[u8]) -> Result<Self, BridgeError> {
        if expected_token.len() < MIN_TOKEN_LEN || expected_token.len() > MAX_TOKEN_LEN {
            return Err(BridgeError::InvalidToken);
        }
        Ok(Self {
            expected_token: expected_token.to_vec(),
            last_nonce: 0,
        })
    }

    /// Returns the highest accepted nonce so far.
    #[must_use]
    pub const fn last_nonce(&self) -> u64 {
        self.last_nonce
    }

    /// Verifies `presented_token` in constant time and advances `last_nonce`
    /// only when `nonce` is strictly greater than the previous nonce and
    /// neither `0` nor `u64::MAX`.
    pub fn verify_and_advance(
        &mut self,
        presented_token: &[u8],
        nonce: u64,
    ) -> Result<(), BridgeError> {
        if presented_token.len() < MIN_TOKEN_LEN || presented_token.len() > MAX_TOKEN_LEN {
            return Err(BridgeError::Unauthorized);
        }
        if !ct_eq_bytes(&self.expected_token, presented_token) {
            return Err(BridgeError::Unauthorized);
        }
        if nonce == 0 || nonce == u64::MAX || nonce <= self.last_nonce {
            return Err(BridgeError::ReplayRejected);
        }
        self.last_nonce = nonce;
        Ok(())
    }
}

/// Lock-free absorbing kill-switch and bounded concurrent session counter.
///
/// Once [`Self::trip`] sets [`KILL_BIT`], it can never be cleared, and all
/// future [`Self::try_begin_session`] calls fail closed immediately.
pub struct BridgeKillSwitch {
    state: AtomicU64,
}

impl BridgeKillSwitch {
    /// Creates an active kill-switch with zero active sessions.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Returns `true` if the kill-switch has been permanently tripped.
    #[must_use]
    pub fn is_tripped(&self) -> bool {
        (self.state.load(Ordering::Acquire) & KILL_BIT) != 0
    }

    /// Returns the current number of active sessions.
    #[must_use]
    pub fn active_sessions(&self) -> u64 {
        self.state.load(Ordering::Acquire) & ACTIVE_MASK
    }

    /// Permanently trips the kill-switch while preserving the active count.
    pub fn trip(&self) {
        self.state.fetch_or(KILL_BIT, Ordering::AcqRel);
    }

    /// Attempts to enter a new bridge session. Fails closed when tripped or
    /// when `MAX_CONCURRENT_SESSIONS` are already active.
    pub fn try_begin_session(&self) -> Result<(), BridgeError> {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & KILL_BIT) != 0 {
                return Err(BridgeError::KillSwitchTripped);
            }
            let active = cur & ACTIVE_MASK;
            if active >= MAX_CONCURRENT_SESSIONS {
                return Err(BridgeError::SessionLimitExceeded);
            }
            let next = active + 1;
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(()),
                Err(observed) => cur = observed,
            }
        }
    }

    /// Leaves an active session, preserving [`KILL_BIT`] if set.
    pub fn end_session(&self) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let active = cur & ACTIVE_MASK;
            if active == 0 {
                return;
            }
            let next = (cur & KILL_BIT) | (active - 1);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(observed) => cur = observed,
            }
        }
    }
}

impl Default for BridgeKillSwitch {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn ct_eq_and_monotonic_nonce_checks() {
        let token = [0x5Au8; 32];
        let mut session = AuthSession::new(&token).unwrap();
        assert!(AuthSession::new(&[0u8; 31]).is_err());
        assert!(AuthSession::new(&[0u8; 129]).is_err());

        assert_eq!(
            session.verify_and_advance(&[0x5Bu8; 32], 1),
            Err(BridgeError::Unauthorized)
        );
        assert_eq!(session.last_nonce(), 0);
        assert_eq!(
            session.verify_and_advance(&token, 0),
            Err(BridgeError::ReplayRejected)
        );
        assert_eq!(
            session.verify_and_advance(&token, u64::MAX),
            Err(BridgeError::ReplayRejected)
        );
        assert_eq!(session.verify_and_advance(&token, 5), Ok(()));
        assert_eq!(session.last_nonce(), 5);
        assert_eq!(
            session.verify_and_advance(&token, 5),
            Err(BridgeError::ReplayRejected)
        );
        assert_eq!(
            session.verify_and_advance(&token, 4),
            Err(BridgeError::ReplayRejected)
        );
        assert_eq!(session.verify_and_advance(&token, 6), Ok(()));
    }

    #[test]
    fn kill_switch_is_absorbing_and_bounded() {
        let ks = BridgeKillSwitch::new();
        for _ in 0..MAX_CONCURRENT_SESSIONS {
            assert_eq!(ks.try_begin_session(), Ok(()));
        }
        assert_eq!(
            ks.try_begin_session(),
            Err(BridgeError::SessionLimitExceeded)
        );
        ks.trip();
        assert!(ks.is_tripped());
        ks.end_session();
        assert!(ks.is_tripped());
        assert_eq!(ks.active_sessions(), MAX_CONCURRENT_SESSIONS - 1);
        assert_eq!(ks.try_begin_session(), Err(BridgeError::KillSwitchTripped));
    }
}
