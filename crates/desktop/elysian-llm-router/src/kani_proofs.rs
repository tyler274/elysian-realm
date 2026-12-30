// SPDX-License-Identifier: MIT OR Apache-2.0
//! Zero-`kani::assume` Kani bounded model-checking proofs for `elysian-llm-router`.

use crate::RouterError;
use crate::credential::{CredentialHandle, CredentialScope};
use crate::endpoint::{EndpointKind, PrivacyTier, ProviderKind, check_egress_firewall};
use crate::hotswap::{pack_route_slot, unpack_route_slot};
use crate::registry::compute_cooldown_secs;

#[kani::proof]
fn kani_pack_unpack_route_slot_bijective() {
    let provider_id: u32 = kani::any();
    let generation: u32 = kani::any();
    assert_eq!(
        unpack_route_slot(pack_route_slot(provider_id, generation)),
        (provider_id, generation)
    );
}

#[kani::proof]
fn kani_cooldown_saturating_bounded() {
    let streak: u32 = kani::any();
    let base_s: u64 = kani::any();
    let max_s: u64 = kani::any();
    let delay = compute_cooldown_secs(streak, base_s, max_s);
    assert!(delay <= max_s);
    if base_s == 0 || max_s == 0 {
        assert_eq!(delay, 0);
    }
}

#[kani::proof]
fn kani_local_only_firewall_blocks_all_remote() {
    let zero_ret: bool = kani::any();
    let now_s: u64 = kani::any();
    let cred = CredentialHandle::new(
        1,
        CredentialScope::OPENROUTER | CredentialScope::PRIVATE_REPO,
        ProviderKind::OpenRouter,
        u64::MAX,
    );
    assert_eq!(
        check_egress_firewall(
            PrivacyTier::LocalOnly,
            EndpointKind::RemoteHttps,
            ProviderKind::OpenRouter,
            zero_ret,
            Some(&cred),
            now_s,
        ),
        Err(RouterError::PrivacyPolicyDenied)
    );
}

#[kani::proof]
fn kani_credential_revoked_or_expired_always_denied() {
    let now_s: u64 = kani::any();
    let expires_at_s: u64 = kani::any();
    let revoked: bool = kani::any();
    let mut cred = CredentialHandle::new(
        9,
        CredentialScope::OPENROUTER,
        ProviderKind::OpenRouter,
        expires_at_s,
    );
    if revoked {
        cred.revoke();
    }
    let res = cred.authorize(now_s, CredentialScope::OPENROUTER, ProviderKind::OpenRouter);
    if revoked {
        assert_eq!(res, Err(RouterError::CredentialRevoked));
    } else if now_s >= expires_at_s {
        assert_eq!(res, Err(RouterError::CredentialExpired));
    } else {
        assert!(res.is_ok());
    }
}
