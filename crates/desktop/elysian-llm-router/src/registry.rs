// SPDX-License-Identifier: MIT OR Apache-2.0
//! Local-first provider registry, multi-account pool, and 429 cooldown failover.

use crate::RouterError;
use crate::credential::CredentialHandle;
use crate::endpoint::{
    PrivacyTier, ProviderKind, ValidatedEndpoint, check_egress_firewall,
    parse_and_validate_endpoint,
};

/// Maximum providers registered in a [`ProviderRegistry`].
pub const MAX_PROVIDERS: usize = 16;
/// Maximum account pool slots registered in a [`ProviderRegistry`].
pub const MAX_ACCOUNTS: usize = 16;

/// Saturating exponential cooldown backoff in seconds for HTTP 429 / quota errors.
#[must_use]
pub const fn compute_cooldown_secs(consecutive_429: u32, base_s: u64, max_s: u64) -> u64 {
    if base_s == 0 || max_s == 0 {
        return 0;
    }
    let shift = if consecutive_429 > 10 {
        10
    } else {
        consecutive_429
    };
    let factor = 1u64 << shift;
    let raw = match base_s.checked_mul(factor) {
        Some(v) => v,
        None => max_s,
    };
    if raw > max_s { max_s } else { raw }
}

/// Registered LLM provider endpoint entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderEntry {
    /// Stable provider identifier.
    pub id: u32,
    /// Backend category.
    pub kind: ProviderKind,
    /// Validated transport endpoint.
    pub endpoint: ValidatedEndpoint,
    /// Routing priority (lower wins within same local/remote class).
    pub priority: u16,
    /// Explicit operator attestation that remote endpoint enforces zero data retention.
    pub zero_retention: bool,
    /// Whether this provider is currently enabled.
    pub enabled: bool,
}

/// Account slot bound to a remote provider (multi-account pool support).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountSlot {
    /// Unique account slot identifier.
    pub id: u32,
    /// Owning provider identifier.
    pub provider_id: u32,
    /// Opaque credential handle (zero secret material).
    pub cred_handle: CredentialHandle,
    /// Cooldown expiration timestamp in seconds (`0` = ready).
    pub cooldown_until_s: u64,
    /// Consecutive HTTP 429 / quota failures observed.
    pub consecutive_429: u32,
    /// Whether the account is administratively disabled.
    pub disabled: bool,
}

/// Selected route returned by [`ProviderRegistry::select_route`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteDecision {
    /// Chosen provider ID.
    pub provider_id: u32,
    /// Chosen provider kind.
    pub provider_kind: ProviderKind,
    /// Selected account slot ID (present for remote providers).
    pub account_id: Option<u32>,
    /// True when the chosen route stays strictly on the local host.
    pub is_local: bool,
}

/// Deterministic local-first LLM provider registry and failover router.
#[derive(Clone, Debug, Default)]
pub struct ProviderRegistry {
    providers: Vec<ProviderEntry>,
    accounts: Vec<AccountSlot>,
}

impl ProviderRegistry {
    /// Creates an empty provider registry.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            providers: Vec::new(),
            accounts: Vec::new(),
        }
    }

    /// Registers a provider after validating its endpoint against local/SSRF rules.
    pub fn register_provider(
        &mut self,
        id: u32,
        kind: ProviderKind,
        raw_endpoint: &str,
        priority: u16,
        zero_retention: bool,
    ) -> Result<(), RouterError> {
        if self.providers.len() >= MAX_PROVIDERS {
            return Err(RouterError::RegistryFull);
        }
        if self.providers.iter().any(|p| p.id == id) {
            return Err(RouterError::DuplicateId);
        }
        let endpoint = parse_and_validate_endpoint(raw_endpoint, kind)?;
        self.providers.push(ProviderEntry {
            id,
            kind,
            endpoint,
            priority,
            zero_retention,
            enabled: true,
        });
        Ok(())
    }

    /// Registers an account slot for a provider.
    pub fn register_account(
        &mut self,
        account_id: u32,
        provider_id: u32,
        cred_handle: CredentialHandle,
    ) -> Result<(), RouterError> {
        if self.accounts.len() >= MAX_ACCOUNTS {
            return Err(RouterError::RegistryFull);
        }
        if !self.providers.iter().any(|p| p.id == provider_id) {
            return Err(RouterError::NotFound);
        }
        if self.accounts.iter().any(|a| a.id == account_id) {
            return Err(RouterError::DuplicateId);
        }
        self.accounts.push(AccountSlot {
            id: account_id,
            provider_id,
            cred_handle,
            cooldown_until_s: 0,
            consecutive_429: 0,
            disabled: false,
        });
        Ok(())
    }

    /// Records an HTTP 429 / quota failure on `account_id`, placing it into
    /// saturating exponential cooldown starting at `now_s`.
    pub fn record_rate_limit(
        &mut self,
        account_id: u32,
        now_s: u64,
        base_s: u64,
        max_s: u64,
    ) -> Result<u64, RouterError> {
        let acct = self
            .accounts
            .iter_mut()
            .find(|a| a.id == account_id)
            .ok_or(RouterError::NotFound)?;
        let delay = compute_cooldown_secs(acct.consecutive_429, base_s, max_s);
        acct.consecutive_429 = acct.consecutive_429.saturating_add(1);
        acct.cooldown_until_s = now_s.saturating_add(delay);
        Ok(acct.cooldown_until_s)
    }

    /// Clears cooldown and consecutive 429 count after a successful response.
    pub fn record_success(&mut self, account_id: u32) -> Result<(), RouterError> {
        let acct = self
            .accounts
            .iter_mut()
            .find(|a| a.id == account_id)
            .ok_or(RouterError::NotFound)?;
        acct.consecutive_429 = 0;
        acct.cooldown_until_s = 0;
        Ok(())
    }

    fn eligible_route_for(
        &self,
        provider: &ProviderEntry,
        tier: PrivacyTier,
        now_s: u64,
    ) -> Option<RouteDecision> {
        if !provider.enabled {
            return None;
        }
        if provider.endpoint.kind.is_local() {
            if check_egress_firewall(
                tier,
                provider.endpoint.kind,
                provider.kind,
                provider.zero_retention,
                None,
                now_s,
            )
            .is_ok()
            {
                return Some(RouteDecision {
                    provider_id: provider.id,
                    provider_kind: provider.kind,
                    account_id: None,
                    is_local: true,
                });
            }
            return None;
        }

        // Remote provider: find best non-cooldown, non-disabled, firewall-passing account.
        // Skip accounts whose `(consecutive_429, id)` cannot beat the current best before
        // running the egress firewall check.
        let mut best_acct: Option<((u32, u32), RouteDecision)> = None;
        for a in &self.accounts {
            if a.provider_id != provider.id || a.disabled || now_s < a.cooldown_until_s {
                continue;
            }
            let key = (a.consecutive_429, a.id);
            if best_acct.is_some_and(|(bk, _)| key >= bk) {
                continue;
            }
            if check_egress_firewall(
                tier,
                provider.endpoint.kind,
                provider.kind,
                provider.zero_retention,
                Some(&a.cred_handle),
                now_s,
            )
            .is_ok()
            {
                best_acct = Some((
                    key,
                    RouteDecision {
                        provider_id: provider.id,
                        provider_kind: provider.kind,
                        account_id: Some(a.id),
                        is_local: false,
                    },
                ));
            }
        }
        best_acct.map(|(_, r)| r)
    }

    /// Selects the best policy-compliant route using strict local-first ordering
    /// (local providers always precede remote providers unless `preferred_id` is
    /// explicitly eligible).
    pub fn select_route(
        &self,
        tier: PrivacyTier,
        now_s: u64,
        preferred_id: Option<u32>,
    ) -> Result<RouteDecision, RouterError> {
        if let Some(pid) = preferred_id
            && let Some(provider) = self.providers.iter().find(|p| p.id == pid)
            && let Some(route) = self.eligible_route_for(provider, tier, now_s)
        {
            return Ok(route);
        }

        // Fast path: scan local providers first so eligible local routes never
        // touch the remote account pool or remote egress firewall checks.
        let mut best_local: Option<((u16, u32), RouteDecision)> = None;
        for provider in &self.providers {
            if !provider.enabled || !provider.endpoint.kind.is_local() {
                continue;
            }
            let rank = (provider.priority, provider.id);
            if best_local.is_some_and(|(br, _)| rank >= br) {
                continue;
            }
            if let Some(route) = self.eligible_route_for(provider, tier, now_s) {
                best_local = Some((rank, route));
            }
        }
        if let Some((_, route)) = best_local {
            return Ok(route);
        }

        let mut best_remote: Option<((u16, u32), RouteDecision)> = None;
        for provider in &self.providers {
            if !provider.enabled || provider.endpoint.kind.is_local() {
                continue;
            }
            let rank = (provider.priority, provider.id);
            if best_remote.is_some_and(|(br, _)| rank >= br) {
                continue;
            }
            if let Some(route) = self.eligible_route_for(provider, tier, now_s) {
                best_remote = Some((rank, route));
            }
        }
        best_remote
            .map(|(_, r)| r)
            .ok_or(RouterError::NoEligibleProvider)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::credential::CredentialScope;

    #[test]
    fn local_first_routing_and_429_account_failover() {
        let mut reg = ProviderRegistry::new();
        reg.register_provider(1, ProviderKind::Ollama, "http://127.0.0.1:11434", 50, false)
            .unwrap();
        reg.register_provider(
            2,
            ProviderKind::OpenRouter,
            "https://openrouter.ai/api/v1",
            1,
            true,
        )
        .unwrap();
        let c1 = CredentialHandle::new(
            1,
            CredentialScope::OPENROUTER | CredentialScope::PRIVATE_REPO,
            ProviderKind::OpenRouter,
            10_000,
        );
        let c2 = CredentialHandle::new(
            2,
            CredentialScope::OPENROUTER | CredentialScope::PRIVATE_REPO,
            ProviderKind::OpenRouter,
            10_000,
        );
        reg.register_account(101, 2, c1).unwrap();
        reg.register_account(102, 2, c2).unwrap();

        // Local-first beats remote even when remote has lower numeric priority (1 vs 50).
        let r = reg
            .select_route(PrivacyTier::CredentialScoped, 100, None)
            .unwrap();
        assert_eq!(r.provider_id, 1);
        assert!(r.is_local);

        // Explicit preferred remote selects account 101; 429 fails over to account 102.
        let r1 = reg
            .select_route(PrivacyTier::PrivateRepo, 100, Some(2))
            .unwrap();
        assert_eq!(r1.account_id, Some(101));
        let until = reg.record_rate_limit(101, 100, 30, 300).unwrap();
        assert_eq!(until, 130);
        let r2 = reg
            .select_route(PrivacyTier::PrivateRepo, 105, Some(2))
            .unwrap();
        assert_eq!(r2.account_id, Some(102));

        // Cooldown expires and success resets streak.
        reg.record_success(101).unwrap();
        let r3 = reg
            .select_route(PrivacyTier::PrivateRepo, 131, Some(2))
            .unwrap();
        assert_eq!(r3.account_id, Some(101));
    }

    #[test]
    fn cooldown_backoff_saturates_cleanly() {
        assert_eq!(compute_cooldown_secs(0, 10, 300), 10);
        assert_eq!(compute_cooldown_secs(1, 10, 300), 20);
        assert_eq!(compute_cooldown_secs(5, 10, 300), 300);
        assert_eq!(compute_cooldown_secs(u32::MAX, u64::MAX, 600), 600);
    }
}
