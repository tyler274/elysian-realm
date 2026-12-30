//! Zero-`kani::assume` bounded model-checking proofs for `elysian-forge-schema`.

use crate::reconcile::{
    DIR_CANONICAL_TO_EXTERNAL, DIR_EXTERNAL_TO_CANONICAL, DIR_NO_OP, EFFECT_NONE, MAX_MIRROR_HOPS,
    ORIGIN_CANONICAL, ORIGIN_EXTERNAL_USER, ORIGIN_MIRROR_BOT, decide_reconcile_raw, next_epoch,
};
use crate::untrusted::{TEXT_CANONICAL_OWNER, authorize_control_plane};

#[kani::proof]
fn kani_untrusted_text_never_authorizes_control_plane() {
    let origin: u8 = kani::any();
    let actor_is_owner: bool = kani::any();
    let non_empty: bool = kani::any();

    let allowed = authorize_control_plane(origin, actor_is_owner, non_empty);
    if allowed {
        assert!(origin == TEXT_CANONICAL_OWNER);
        assert!(actor_is_owner);
        assert!(non_empty);
    }
    if origin != TEXT_CANONICAL_OWNER {
        assert!(!allowed);
    }
}

#[kani::proof]
fn kani_reconcile_echo_and_bot_never_loop() {
    let origin: u8 = kani::any();
    let is_echo_marker: bool = kani::any();
    let hop_count: u8 = kani::any();
    let incoming_epoch: u64 = kani::any();
    let canonical_epoch: u64 = kani::any();
    let external_epoch: u64 = kani::any();
    let content_hash: u64 = kani::any();
    let last_synced_hash: u64 = kani::any();

    let (dir, eff) = decide_reconcile_raw(
        origin,
        is_echo_marker,
        hop_count,
        incoming_epoch,
        canonical_epoch,
        external_epoch,
        content_hash,
        last_synced_hash,
    );
    if is_echo_marker || origin == ORIGIN_MIRROR_BOT {
        assert!(dir == DIR_NO_OP);
        assert!(eff == EFFECT_NONE);
    }
}

#[kani::proof]
fn kani_reconcile_idempotent_same_hash_is_noop() {
    let origin: u8 = kani::any();
    let is_echo_marker: bool = kani::any();
    let hop_count: u8 = kani::any();
    let incoming_epoch: u64 = kani::any();
    let canonical_epoch: u64 = kani::any();
    let external_epoch: u64 = kani::any();
    let hash: u64 = kani::any();

    let (dir, eff) = decide_reconcile_raw(
        origin,
        is_echo_marker,
        hop_count,
        incoming_epoch,
        canonical_epoch,
        external_epoch,
        hash,
        hash,
    );
    assert!(dir == DIR_NO_OP);
    assert!(eff == EFFECT_NONE);
}

#[kani::proof]
fn kani_reconcile_hop_limit_and_stale_epoch_fail_closed() {
    let origin: u8 = kani::any();
    let is_echo_marker: bool = kani::any();
    let hop_count: u8 = kani::any();
    let incoming_epoch: u64 = kani::any();
    let canonical_epoch: u64 = kani::any();
    let external_epoch: u64 = kani::any();
    let content_hash: u64 = kani::any();
    let last_synced_hash: u64 = kani::any();

    let (dir, eff) = decide_reconcile_raw(
        origin,
        is_echo_marker,
        hop_count,
        incoming_epoch,
        canonical_epoch,
        external_epoch,
        content_hash,
        last_synced_hash,
    );
    if hop_count >= MAX_MIRROR_HOPS {
        assert!(dir == DIR_NO_OP);
        assert!(eff == EFFECT_NONE);
    }
    if origin == ORIGIN_EXTERNAL_USER && incoming_epoch <= canonical_epoch {
        assert!(dir == DIR_NO_OP);
        assert!(eff == EFFECT_NONE);
    }
    if origin == ORIGIN_CANONICAL
        && (incoming_epoch <= external_epoch || incoming_epoch < canonical_epoch)
    {
        assert!(dir == DIR_NO_OP);
        assert!(eff == EFFECT_NONE);
    }
}

#[kani::proof]
fn kani_reconcile_inbound_never_triggers_control_plane() {
    let origin: u8 = kani::any();
    let is_echo_marker: bool = kani::any();
    let hop_count: u8 = kani::any();
    let incoming_epoch: u64 = kani::any();
    let canonical_epoch: u64 = kani::any();
    let external_epoch: u64 = kani::any();
    let content_hash: u64 = kani::any();
    let last_synced_hash: u64 = kani::any();

    let (dir, eff) = decide_reconcile_raw(
        origin,
        is_echo_marker,
        hop_count,
        incoming_epoch,
        canonical_epoch,
        external_epoch,
        content_hash,
        last_synced_hash,
    );
    if dir == DIR_EXTERNAL_TO_CANONICAL {
        assert!(origin == ORIGIN_EXTERNAL_USER);
        assert!(eff == EFFECT_NONE);
    }
    if dir == DIR_CANONICAL_TO_EXTERNAL {
        assert!(origin == ORIGIN_CANONICAL);
    }
    if origin != ORIGIN_CANONICAL {
        assert!(eff == EFFECT_NONE);
    }
}

#[kani::proof]
fn kani_mirror_fence_monotonic_epoch_no_overflow() {
    let current: u64 = kani::any();
    match next_epoch(current) {
        Some(next) => {
            assert!(next == current + 1 && next > current);
        }
        None => {
            assert!(current == u64::MAX);
        }
    }
}
