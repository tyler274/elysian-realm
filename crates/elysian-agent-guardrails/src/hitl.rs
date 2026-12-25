//! Non-replayable human-in-the-loop (HITL) approval tokens and bounded ledger.

use crate::GuardrailError;
use crate::capability::CapSet;

/// Maximum number of consumed token IDs retained in the bounded anti-replay ledger.
pub const MAX_CONSUMED_TOKENS: usize = 64;

/// Single-use HITL approval token bound to one action digest, capability scope,
/// and expiration tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApprovalToken {
    /// Non-zero unique token identifier.
    pub token_id: u64,
    /// Domain-separated 64-bit digest of the exact approved action payload.
    pub action_digest: u64,
    /// Capability scope authorized by this approval.
    pub approved_caps: CapSet,
    /// Inclusive expiration tick (`now_tick > expires_at_tick` rejects).
    pub expires_at_tick: u64,
}

/// Bounded anti-replay ledger enforcing single-use consumption of [`ApprovalToken`].
#[derive(Clone, Debug)]
pub struct TokenLedger {
    consumed: [u64; MAX_CONSUMED_TOKENS],
    count: usize,
    high_water_id: u64,
}

impl Default for TokenLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl TokenLedger {
    /// Creates an empty ledger with zero consumed tokens.
    pub const fn new() -> Self {
        Self {
            consumed: [0; MAX_CONSUMED_TOKENS],
            count: 0,
            high_water_id: 0,
        }
    }

    /// Returns the number of consumed token entries currently tracked.
    pub const fn consumed_count(&self) -> usize {
        self.count
    }

    /// Returns the highest consumed token ID observed so far.
    pub const fn high_water_id(&self) -> u64 {
        self.high_water_id
    }

    /// Returns `true` if `token_id` was already consumed.
    pub fn is_consumed(&self, token_id: u64) -> bool {
        if token_id == 0 {
            return true;
        }
        let mut i = 0usize;
        while i < self.count {
            if self.consumed[i] == token_id {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Validates and atomically consumes `token` for the given action parameters.
    ///
    /// Rejects zero IDs, replays, expired tokens, mismatched digests,
    /// insufficient capability scopes, or ledger saturation (fail closed).
    pub fn consume(
        &mut self,
        token: ApprovalToken,
        action_digest: u64,
        required_caps: CapSet,
        now_tick: u64,
    ) -> Result<(), GuardrailError> {
        if token.token_id == 0 || self.is_consumed(token.token_id) {
            return Err(GuardrailError::TokenReplayed);
        }
        if now_tick > token.expires_at_tick {
            return Err(GuardrailError::TokenExpired);
        }
        if token.action_digest != action_digest || !token.approved_caps.contains(required_caps) {
            return Err(GuardrailError::TokenMismatch);
        }
        if self.count >= MAX_CONSUMED_TOKENS {
            return Err(GuardrailError::TokenLedgerFull);
        }
        self.consumed[self.count] = token.token_id;
        self.count += 1;
        if token.token_id > self.high_water_id {
            self.high_water_id = token.token_id;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::Capability;

    #[test]
    fn token_single_use_expiry_and_scope_checks() {
        let mut ledger = TokenLedger::new();
        let disk = CapSet::singleton(Capability::DiskPartition);
        let tok = ApprovalToken {
            token_id: 42,
            action_digest: 0xDEAD_BEEF,
            approved_caps: disk,
            expires_at_tick: 100,
        };

        assert_eq!(
            ledger.consume(tok, 0xCAFE_BABE, disk, 10),
            Err(GuardrailError::TokenMismatch)
        );
        assert_eq!(
            ledger.consume(tok, 0xDEAD_BEEF, disk, 101),
            Err(GuardrailError::TokenExpired)
        );
        assert_eq!(ledger.consumed_count(), 0);
        assert_eq!(ledger.consume(tok, 0xDEAD_BEEF, disk, 100), Ok(()));
        assert_eq!(ledger.consumed_count(), 1);
        assert_eq!(ledger.high_water_id(), 42);
        assert_eq!(
            ledger.consume(tok, 0xDEAD_BEEF, disk, 100),
            Err(GuardrailError::TokenReplayed)
        );
    }

    #[test]
    fn token_ledger_fails_closed_when_full() {
        let mut ledger = TokenLedger::new();
        let ro = CapSet::singleton(Capability::ReadOnly);
        for id in 1..=(MAX_CONSUMED_TOKENS as u64) {
            let tok = ApprovalToken {
                token_id: id,
                action_digest: id,
                approved_caps: ro,
                expires_at_tick: 500,
            };
            assert_eq!(ledger.consume(tok, id, ro, 1), Ok(()));
        }
        let overflow = ApprovalToken {
            token_id: 999,
            action_digest: 999,
            approved_caps: ro,
            expires_at_tick: 500,
        };
        assert_eq!(
            ledger.consume(overflow, 999, ro, 1),
            Err(GuardrailError::TokenLedgerFull)
        );
    }
}
