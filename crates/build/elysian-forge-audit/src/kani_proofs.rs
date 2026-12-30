//! Zero-`kani::assume` CBMC harnesses for `elysian-forge-audit`.

use crate::git_audit::{
    MAX_DECOMPRESSED_BYTES, MAX_DELTA_DEPTH, MAX_PACK_OBJECTS, check_commit_attestation,
    check_pack_delta_bounds,
};
use crate::irontomb_audit::check_web_request_csrf;
use crate::shadow_audit::{
    EventOrigin, WriteLayer, check_outbound_write_allowed, check_sync_echo_loop,
};

#[kani::proof]
fn kani_pack_delta_bounds_fail_closed() {
    let count: u32 = kani::any();
    let depth: u32 = kani::any();
    let comp: u64 = kani::any();
    let decomp: u64 = kani::any();
    if check_pack_delta_bounds(count, depth, comp, decomp).is_ok() {
        assert!(count >= 1 && count <= MAX_PACK_OBJECTS);
        assert!(depth <= MAX_DELTA_DEPTH);
        assert!(decomp <= MAX_DECOMPRESSED_BYTES);
    }
}

#[kani::proof]
fn kani_commit_attestation_requires_ed25519_and_dco() {
    let has_sig: bool = kani::any();
    let is_ed25519: bool = kani::any();
    let verified: bool = kani::any();
    let dco: bool = kani::any();
    if check_commit_attestation(has_sig, is_ed25519, verified, dco).is_ok() {
        assert!(has_sig && is_ed25519 && verified && dco);
    }
}

#[kani::proof]
fn kani_shadow_mode_blocks_outbound_at_both_layers() {
    let shadow: bool = kani::any();
    let is_write: bool = kani::any();
    let layer = if kani::any() {
        WriteLayer::Policy
    } else {
        WriteLayer::Transport
    };
    if check_outbound_write_allowed(shadow, is_write, layer).is_ok() {
        assert!(!(shadow && is_write));
    }
}

#[kani::proof]
fn kani_echo_loop_never_reingests_local_or_stale() {
    let origin = if kani::any() {
        EventOrigin::AuthoritativeUpstream
    } else {
        EventOrigin::LocalShadowMirror
    };
    let seq: u64 = kani::any();
    let last: u64 = kani::any();
    if check_sync_echo_loop(origin, seq, last).is_ok() {
        assert!(matches!(origin, EventOrigin::AuthoritativeUpstream));
        assert!(seq > 0 && seq > last);
    }
}

#[kani::proof]
fn kani_csrf_blocks_mutating_without_origin_and_token() {
    let mutating: bool = kani::any();
    let same_origin: bool = kani::any();
    let valid_token: bool = kani::any();
    if check_web_request_csrf(mutating, same_origin, valid_token).is_ok() {
        if mutating {
            assert!(same_origin && valid_token);
        }
    }
}
