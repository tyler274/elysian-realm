//! Zero-`kani::assume` bounded model-checking proofs for `elysian-forge-ci`.

use elysian_forge_schema::entities::CiStatus;
use elysian_forge_schema::untrusted::TEXT_CANONICAL_OWNER;

use crate::auth::authorize_ci_raw;
use crate::cas::is_cas_access_allowed;
use crate::reporter::{aggregate_ci_status, status_precedence_rank};
use crate::runner::{
    EVENT_CLEANUP_FAILED, STATE_CANCELLING, STATE_CLEANING_UP, STATE_TORN_DOWN, next_runner_state,
    pack_runner_fence, unpack_runner_fence,
};

/// Fail-closed CI authorization requires canonical owner origin, owner actor,
/// non-empty payload, accepted pre-receive, and approval for fork PRs.
#[kani::proof]
fn kani_authorize_ci_raw_fail_closed() {
    let origin: u8 = kani::any();
    let actor_is_owner: bool = kani::any();
    let payload_non_empty: bool = kani::any();
    let pre_receive_accepted: bool = kani::any();
    let is_fork_pr: bool = kani::any();
    let explicit_owner_approval: bool = kani::any();

    let allowed = authorize_ci_raw(
        origin,
        actor_is_owner,
        payload_non_empty,
        pre_receive_accepted,
        is_fork_pr,
        explicit_owner_approval,
    );
    if allowed {
        assert!(origin == TEXT_CANONICAL_OWNER);
        assert!(actor_is_owner);
        assert!(payload_non_empty);
        assert!(pre_receive_accepted);
        assert!(!is_fork_pr || explicit_owner_approval);
    }
}

/// Packing and unpacking the lock-free runner fence word is bijective for all
/// valid state tags.
#[kani::proof]
fn kani_runner_fence_pack_unpack_roundtrip() {
    let state_tag: u8 = kani::any();
    let cancelled: bool = kani::any();
    let epoch: u32 = kani::any();
    let packed = pack_runner_fence(state_tag, cancelled, epoch);
    assert_eq!(unpack_runner_fence(packed), (state_tag, cancelled, epoch));
}

/// Once `TornDown`, no event ever returns a runnable/provisioning state; and
/// failed cleanup never transitions to `TornDown`.
#[kani::proof]
fn kani_runner_teardown_and_cleanup_failed_safe() {
    let event: u8 = kani::any();
    let after_td = next_runner_state(STATE_TORN_DOWN, event);
    assert!(after_td == STATE_TORN_DOWN || after_td == u8::MAX);

    let state: u8 = kani::any();
    let after_fail = next_runner_state(state, EVENT_CLEANUP_FAILED);
    assert!(after_fail != STATE_TORN_DOWN);
    if state == STATE_CANCELLING || state == STATE_CLEANING_UP {
        assert_eq!(after_fail, STATE_CLEANING_UP);
    }
}

/// Shared CAS datasets can never be mounted writable.
#[kani::proof]
fn kani_shared_cas_rejects_read_write() {
    let is_shared: bool = kani::any();
    let is_ro: bool = kani::any();
    let allowed = is_cas_access_allowed(is_shared, is_ro);
    if is_shared && !is_ro {
        assert!(!allowed);
    }
}

/// Any `Failure` job dominates every two-job aggregation.
#[kani::proof]
fn kani_aggregate_ci_status_failure_dominates() {
    let a = status_from_u8(kani::any());
    let b = status_from_u8(kani::any());
    let agg = aggregate_ci_status(&[a, b]);
    assert!(status_precedence_rank(agg) >= status_precedence_rank(a));
    assert!(status_precedence_rank(agg) >= status_precedence_rank(b));
    if a == CiStatus::Failure || b == CiStatus::Failure {
        assert_eq!(agg, CiStatus::Failure);
    }
}

const fn status_from_u8(tag: u8) -> CiStatus {
    match tag % 6 {
        0 => CiStatus::Queued,
        1 => CiStatus::Running,
        2 => CiStatus::Success,
        3 => CiStatus::Failure,
        4 => CiStatus::Cancelled,
        _ => CiStatus::Skipped,
    }
}

#[kani::proof]
fn kani_webhook_timestamp_window_no_overflow() {
    use crate::auth::verify_webhook_timestamp_window;

    let now: u64 = kani::any();
    let ts: u64 = kani::any();
    let skew: u64 = kani::any();
    let ok = verify_webhook_timestamp_window(now, ts, skew);
    let diff = if now >= ts { now - ts } else { ts - now };
    assert_eq!(ok, diff <= skew);
}

#[kani::proof]
fn kani_ct_eq_bytes_symmetric_and_reflexive() {
    use crate::auth::ct_eq_bytes;

    let a: [u8; 4] = kani::any();
    let b: [u8; 4] = kani::any();
    assert!(ct_eq_bytes(&a, &a));
    assert_eq!(ct_eq_bytes(&a, &b), a == b);
    assert_eq!(ct_eq_bytes(&a, &b), ct_eq_bytes(&b, &a));
    assert!(!ct_eq_bytes(&a[..3], &b));
}
