//! Zero-`kani::assume` Kani formal verification harnesses for
//! `elysian-forge-mirror` (`DAB-1017`, `DAB-1012`).

use crate::redact::{
    MAX_OUTBOUND_BYTES, REDACT_ALLOW, REDACT_DENY_EMPTY_URL, REDACT_DENY_NON_HTTPS,
    REDACT_DENY_OVERSIZED, REDACT_DENY_PRIVATE_SNAPSHOT, REDACT_DENY_SECRET,
    evaluate_redaction_gate,
};
use crate::transport::compute_backoff_ms;
use elysian_forge_schema::reconcile::{
    DIR_NO_OP, EFFECT_NONE, MAX_MIRROR_HOPS, ORIGIN_EXTERNAL_USER, ORIGIN_MIRROR_BOT,
    decide_reconcile_raw,
};

#[kani::proof]
fn kani_redaction_gate_fail_closed() {
    let is_private_snapshot: bool = kani::any();
    let contains_secret: bool = kani::any();
    let url_non_empty: bool = kani::any();
    let is_https: bool = kani::any();
    let payload_len: usize = kani::any();

    let code = evaluate_redaction_gate(
        is_private_snapshot,
        contains_secret,
        url_non_empty,
        is_https,
        payload_len,
    );

    if code == REDACT_ALLOW {
        assert!(!is_private_snapshot);
        assert!(!contains_secret);
        assert!(url_non_empty);
        assert!(is_https);
        assert!(payload_len <= MAX_OUTBOUND_BYTES);
    } else {
        assert!(
            code == REDACT_DENY_PRIVATE_SNAPSHOT
                || code == REDACT_DENY_EMPTY_URL
                || code == REDACT_DENY_NON_HTTPS
                || code == REDACT_DENY_OVERSIZED
                || code == REDACT_DENY_SECRET
        );
    }

    if is_private_snapshot {
        assert_eq!(code, REDACT_DENY_PRIVATE_SNAPSHOT);
    }
    if !is_private_snapshot
        && url_non_empty
        && is_https
        && payload_len <= MAX_OUTBOUND_BYTES
        && contains_secret
    {
        assert_eq!(code, REDACT_DENY_SECRET);
    }
}

#[kani::proof]
fn kani_backoff_bounded_and_overflow_free() {
    let attempt: u8 = kani::any();
    let base_ms: u64 = kani::any();
    let max_ms: u64 = kani::any();

    let delay = compute_backoff_ms(attempt, base_ms, max_ms);
    if max_ms == 0 || base_ms == 0 {
        assert_eq!(delay, 0);
    } else {
        assert!(delay <= max_ms);
    }
}

#[kani::proof]
fn kani_mirror_anti_loop_holds_for_echo_bot_and_hop_limit() {
    let origin: u8 = kani::any();
    let is_echo_marker: bool = kani::any();
    let hop_count: u8 = kani::any();
    let incoming_epoch: u64 = kani::any();
    let canonical_epoch: u64 = kani::any();
    let external_epoch: u64 = kani::any();
    let content_hash: u64 = kani::any();
    let last_synced_hash: u64 = kani::any();

    let (dir, effect) = decide_reconcile_raw(
        origin,
        is_echo_marker,
        hop_count,
        incoming_epoch,
        canonical_epoch,
        external_epoch,
        content_hash,
        last_synced_hash,
    );

    if is_echo_marker
        || origin == ORIGIN_MIRROR_BOT
        || hop_count >= MAX_MIRROR_HOPS
        || content_hash == last_synced_hash
    {
        assert_eq!(dir, DIR_NO_OP);
        assert_eq!(effect, EFFECT_NONE);
    }
}

#[kani::proof]
fn kani_external_inbound_never_grants_control_plane() {
    let is_echo_marker: bool = kani::any();
    let hop_count: u8 = kani::any();
    let incoming_epoch: u64 = kani::any();
    let canonical_epoch: u64 = kani::any();
    let external_epoch: u64 = kani::any();
    let content_hash: u64 = kani::any();
    let last_synced_hash: u64 = kani::any();

    let (_, effect) = decide_reconcile_raw(
        ORIGIN_EXTERNAL_USER,
        is_echo_marker,
        hop_count,
        incoming_epoch,
        canonical_epoch,
        external_epoch,
        content_hash,
        last_synced_hash,
    );
    assert_eq!(effect, EFFECT_NONE);
}

#[kani::proof]
fn kani_mirror_hop_overflow_flagged_noop() {
    let origin: u8 = kani::any();
    let hop_count: u8 = kani::any();
    let incoming_epoch: u64 = kani::any();
    let canonical_epoch: u64 = kani::any();
    let external_epoch: u64 = kani::any();
    let content_hash: u64 = kani::any();
    let last_synced_hash: u64 = kani::any();
    let is_echo_marker = hop_count > MAX_MIRROR_HOPS;

    let (dir, effect) = decide_reconcile_raw(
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
        assert_eq!(dir, DIR_NO_OP);
        assert_eq!(effect, EFFECT_NONE);
    }
}

#[kani::proof]
fn kani_shadow_mode_never_allows_outbound_write() {
    let scope_registered: bool = kani::any();
    let is_https: bool = kani::any();
    let method_code: u8 = kani::any();
    let is_readonly_graphql: bool = kani::any();
    let writes_authoritative_ref: bool = kani::any();

    let code = crate::shadow::evaluate_shadow_write_gate(
        true,
        scope_registered,
        is_https,
        method_code,
        is_readonly_graphql,
        writes_authoritative_ref,
    );

    if code == crate::shadow::SHADOW_ALLOW_READ {
        assert!(scope_registered);
        assert!(is_https);
        assert!(!writes_authoritative_ref);
        assert!(
            method_code == crate::shadow::METHOD_CODE_GET
                || (method_code == crate::shadow::METHOD_CODE_POST && is_readonly_graphql)
        );
    }
    if method_code == crate::shadow::METHOD_CODE_PUT
        || method_code == crate::shadow::METHOD_CODE_PATCH
        || (method_code == crate::shadow::METHOD_CODE_POST && !is_readonly_graphql)
        || writes_authoritative_ref
    {
        assert_ne!(code, crate::shadow::SHADOW_ALLOW_READ);
    }
}

#[kani::proof]
fn kani_shadow_parity_bps_bounded() {
    let matched: u64 = kani::any();
    let total: u64 = kani::any();
    let bps = crate::shadow::shadow_parity_bps(matched, total);
    assert!(bps <= 10_000);
    if total == 0 {
        assert_eq!(bps, 0);
    }
}
