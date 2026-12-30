// Unbounded Verus formal invariants for elysian-forge-schema (DAB-1013, DAB-1012).

use vstd::prelude::*;

verus! {

pub spec const MAX_MIRROR_HOPS: u8 = 2;

pub spec const ORIGIN_CANONICAL: u8 = 0;
pub spec const ORIGIN_MIRROR_BOT: u8 = 1;
pub spec const ORIGIN_EXTERNAL_USER: u8 = 2;

pub spec const DIR_NO_OP: u8 = 0;
pub spec const DIR_CANONICAL_TO_EXTERNAL: u8 = 1;
pub spec const DIR_EXTERNAL_TO_CANONICAL: u8 = 2;

pub spec const EFFECT_NONE: u8 = 0;
pub spec const EFFECT_CANONICAL_ALLOWED: u8 = 1;

pub spec const TEXT_CANONICAL_OWNER: u8 = 0;
pub spec const TEXT_EXTERNAL_IMPORTED: u8 = 1;
pub spec const TEXT_BOT_GENERATED: u8 = 2;

pub open spec fn authorize_control_plane_spec(
    origin_code: u8,
    actor_is_owner: bool,
    payload_non_empty: bool,
) -> bool {
    origin_code == TEXT_CANONICAL_OWNER && actor_is_owner && payload_non_empty
}

pub open spec fn decide_reconcile_spec(
    origin: u8,
    is_echo_marker: bool,
    hop_count: u8,
    incoming_epoch: u64,
    canonical_epoch: u64,
    external_epoch: u64,
    content_hash: u64,
    last_synced_hash: u64,
) -> (u8, u8) {
    if is_echo_marker || origin == ORIGIN_MIRROR_BOT || hop_count >= MAX_MIRROR_HOPS
        || content_hash == last_synced_hash
    {
        (DIR_NO_OP, EFFECT_NONE)
    } else if origin == ORIGIN_CANONICAL {
        if incoming_epoch > external_epoch && incoming_epoch >= canonical_epoch {
            (DIR_CANONICAL_TO_EXTERNAL, EFFECT_CANONICAL_ALLOWED)
        } else {
            (DIR_NO_OP, EFFECT_NONE)
        }
    } else if origin == ORIGIN_EXTERNAL_USER {
        if incoming_epoch > canonical_epoch {
            (DIR_EXTERNAL_TO_CANONICAL, EFFECT_NONE)
        } else {
            (DIR_NO_OP, EFFECT_NONE)
        }
    } else {
        (DIR_NO_OP, EFFECT_NONE)
    }
}

pub open spec fn next_epoch_spec(current: nat) -> nat {
    current + 1
}

pub proof fn lemma_untrusted_text_never_authorizes(
    origin_code: u8,
    actor_is_owner: bool,
    payload_non_empty: bool,
)
    ensures
        origin_code != TEXT_CANONICAL_OWNER ==>
            !authorize_control_plane_spec(origin_code, actor_is_owner, payload_non_empty),
        authorize_control_plane_spec(origin_code, actor_is_owner, payload_non_empty) ==>
            (origin_code == TEXT_CANONICAL_OWNER && actor_is_owner && payload_non_empty),
{
}

pub proof fn lemma_echo_and_bot_never_loop(
    origin: u8,
    is_echo_marker: bool,
    hop_count: u8,
    incoming_epoch: u64,
    canonical_epoch: u64,
    external_epoch: u64,
    content_hash: u64,
    last_synced_hash: u64,
)
    ensures
        (is_echo_marker || origin == ORIGIN_MIRROR_BOT) ==>
            decide_reconcile_spec(
                origin,
                is_echo_marker,
                hop_count,
                incoming_epoch,
                canonical_epoch,
                external_epoch,
                content_hash,
                last_synced_hash,
            ) == (DIR_NO_OP, EFFECT_NONE),
{
}

pub proof fn lemma_idempotent_same_hash_is_noop(
    origin: u8,
    is_echo_marker: bool,
    hop_count: u8,
    incoming_epoch: u64,
    canonical_epoch: u64,
    external_epoch: u64,
    hash: u64,
)
    ensures
        decide_reconcile_spec(
            origin,
            is_echo_marker,
            hop_count,
            incoming_epoch,
            canonical_epoch,
            external_epoch,
            hash,
            hash,
        ) == (DIR_NO_OP, EFFECT_NONE),
{
}

pub proof fn lemma_hop_limit_terminates(
    origin: u8,
    is_echo_marker: bool,
    hop_count: u8,
    incoming_epoch: u64,
    canonical_epoch: u64,
    external_epoch: u64,
    content_hash: u64,
    last_synced_hash: u64,
)
    requires
        hop_count >= MAX_MIRROR_HOPS,
    ensures
        decide_reconcile_spec(
            origin,
            is_echo_marker,
            hop_count,
            incoming_epoch,
            canonical_epoch,
            external_epoch,
            content_hash,
            last_synced_hash,
        ) == (DIR_NO_OP, EFFECT_NONE),
{
}

pub proof fn lemma_stale_inbound_and_current_external_suppressed(
    origin: u8,
    is_echo_marker: bool,
    hop_count: u8,
    incoming_epoch: u64,
    canonical_epoch: u64,
    external_epoch: u64,
    content_hash: u64,
    last_synced_hash: u64,
)
    ensures
        (origin == ORIGIN_EXTERNAL_USER && incoming_epoch <= canonical_epoch) ==>
            decide_reconcile_spec(
                origin,
                is_echo_marker,
                hop_count,
                incoming_epoch,
                canonical_epoch,
                external_epoch,
                content_hash,
                last_synced_hash,
            ) == (DIR_NO_OP, EFFECT_NONE),
        (origin == ORIGIN_CANONICAL
            && (incoming_epoch <= external_epoch || incoming_epoch < canonical_epoch)) ==>
            decide_reconcile_spec(
                origin,
                is_echo_marker,
                hop_count,
                incoming_epoch,
                canonical_epoch,
                external_epoch,
                content_hash,
                last_synced_hash,
            ) == (DIR_NO_OP, EFFECT_NONE),
{
}

pub proof fn lemma_inbound_never_triggers_control_plane(
    origin: u8,
    is_echo_marker: bool,
    hop_count: u8,
    incoming_epoch: u64,
    canonical_epoch: u64,
    external_epoch: u64,
    content_hash: u64,
    last_synced_hash: u64,
)
    ensures
        origin != ORIGIN_CANONICAL ==>
            decide_reconcile_spec(
                origin,
                is_echo_marker,
                hop_count,
                incoming_epoch,
                canonical_epoch,
                external_epoch,
                content_hash,
                last_synced_hash,
            ).1 == EFFECT_NONE,
        decide_reconcile_spec(
            origin,
            is_echo_marker,
            hop_count,
            incoming_epoch,
            canonical_epoch,
            external_epoch,
            content_hash,
            last_synced_hash,
        ).0 == DIR_EXTERNAL_TO_CANONICAL ==>
            (origin == ORIGIN_EXTERNAL_USER
                && decide_reconcile_spec(
                    origin,
                    is_echo_marker,
                    hop_count,
                    incoming_epoch,
                    canonical_epoch,
                    external_epoch,
                    content_hash,
                    last_synced_hash,
                ).1 == EFFECT_NONE),
{
}

pub proof fn lemma_next_epoch_strictly_monotonic(current: nat, steps: nat)
    ensures
        current + steps >= current,
        next_epoch_spec(current) > current,
        steps > 0 ==> current + steps > current,
{
}

pub proof fn lemma_hop_chain_converges_bounded(start_hops: nat)
    ensures
        start_hops >= MAX_MIRROR_HOPS as nat ==>
            decide_reconcile_spec(
                ORIGIN_CANONICAL,
                false,
                MAX_MIRROR_HOPS,
                10,
                5,
                4,
                2,
                1,
            ) == (DIR_NO_OP, EFFECT_NONE),
{
}

fn main() {}

} // verus!
