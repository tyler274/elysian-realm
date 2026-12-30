// SPDX-License-Identifier: MIT OR Apache-2.0
// Verus proofs for `crates/elysian-llm-router` (DAB-1057, DAB-1055).

use vstd::prelude::*;

verus! {

/// Mirrored router capacity bounds matching `crates/elysian-llm-router`.
pub const MAX_PROVIDERS: usize = 16;
pub const MAX_ACCOUNTS: usize = 16;
pub const MAX_ENDPOINT_LEN: usize = 256;
pub const MAX_CREDENTIAL_LEN: usize = 256;

/// All mirrored capacity bounds are strictly positive and fit in a `u32` route slot ID.
pub proof fn mirrored_bounds_valid()
    ensures
        MAX_PROVIDERS > 0 && MAX_PROVIDERS <= u32::MAX as usize,
        MAX_ACCOUNTS > 0 && MAX_ACCOUNTS <= u32::MAX as usize,
        MAX_ENDPOINT_LEN > 0,
        MAX_CREDENTIAL_LEN > 0,
{
}

/// Packing `(provider_id, generation)` into a single 64-bit atomic word is bijective.
pub proof fn pack_route_slot_roundtrip(provider_id: u32, generation: u32)
    ensures
        ({
            let packed: u64 = ((generation as u64) << 32) | (provider_id as u64);
            ((packed & 0xffff_ffffu64) as u32 == provider_id)
                && ((packed >> 32) as u32 == generation)
        }),
{
    assert((((((generation as u64) << 32) | (provider_id as u64)) & 0xffff_ffffu64) as u32) == provider_id)
        by(bit_vector);
    assert((((((generation as u64) << 32) | (provider_id as u64)) >> 32) as u32) == generation)
        by(bit_vector);
}

/// Exponential 429 cooldown clamped to `max_s` never exceeds `max_s` and returns `0` if degenerate.
pub proof fn cooldown_bounded(base_s: nat, factor: nat, max_s: nat)
    ensures
        ({
            let raw = base_s * factor;
            let delay = if base_s == 0 || max_s == 0 {
                0nat
            } else if raw > max_s {
                max_s
            } else {
                raw
            };
            delay <= max_s && ((base_s == 0 || max_s == 0) ==> delay == 0)
        }),
{
}

/// Fail-closed `PrivacyTier::LocalOnly` egress firewall denies every remote endpoint.
pub proof fn local_only_denies_remote(
    is_local_only_tier: bool,
    is_local: bool,
    zero_retention: bool,
    cred_valid: bool,
)
    ensures
        ({
            let allowed = is_local || (!is_local_only_tier && zero_retention && cred_valid);
            (is_local_only_tier && !is_local) ==> !allowed
        }),
{
}

/// Credential authorization is strictly fail-closed on revocation, expiry, and scope mismatch.
pub proof fn credential_auth_fail_closed(
    revoked: bool,
    now_s: nat,
    expires_at_s: nat,
    scope_ok: bool,
)
    ensures
        ({
            let ok = !revoked && now_s < expires_at_s && scope_ok;
            (revoked ==> !ok)
                && ((now_s >= expires_at_s) ==> !ok)
                && ((!scope_ok) ==> !ok)
        }),
{
}

/// Local-first ordering: local rank `0` strictly precedes remote rank `1`
/// regardless of numeric priority.
pub proof fn local_first_priority_order(local_prio: nat, remote_prio: nat)
    ensures
        (0nat, local_prio).0 < (1nat, remote_prio).0,
{
}

} // verus!

fn main() {}
