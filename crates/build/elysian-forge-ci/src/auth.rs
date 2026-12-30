//! Fail-closed owner-only authorization gate for CI workflow triggers.
//!
//! Reuses [`elysian_forge_schema::untrusted`] and
//! [`elysian_forge_git::policy`] so external or bot text, rejected pushes,
//! unsigned protected-ref updates, and unapproved fork PRs can never dispatch
//! an ephemeral runner.

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};
#[cfg(not(all(test, loom)))]
use std::sync::atomic::{AtomicU64, Ordering};

use elysian_forge_git::policy::{PreReceiveVerdict, is_protected_ref};
use elysian_forge_schema::untrusted::{
    ControlPlaneAction, ControlPlaneDecision, ControlPlaneDenyReason, UntrustedText,
    authorize_action, authorize_control_plane,
};

/// Maximum number of owner principals held in a static CI allowlist.
pub const MAX_ALLOWED_OWNERS: usize = 16;
/// Maximum allowed clock skew (seconds) for webhook replay-window checks.
pub const DEFAULT_WEBHOOK_MAX_SKEW_SECS: u64 = 300;
/// Capacity of the bounded [`WebhookReplayGuard`] ring buffer.
pub const WEBHOOK_REPLAY_CAP: usize = 64;

/// Constant-time byte-slice equality check (`CWE-208`).
///
/// Returns `false` if lengths differ. When lengths match, inspects every byte
/// without early exit.
#[must_use]
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < a.len() {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

#[inline]
const fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Verifies a hex-encoded webhook HMAC or ED25519 signature digest against
/// `expected_bytes` in constant time with zero heap allocations (`CWE-208`).
///
/// Accepts an optional `"sha256="` prefix. Rejects non-hex bytes and wrong
/// lengths fail-closed.
#[must_use]
pub fn verify_webhook_mac_hex(expected_bytes: &[u8], provided_hex: &str) -> bool {
    let raw = provided_hex
        .strip_prefix("sha256=")
        .unwrap_or(provided_hex)
        .as_bytes();
    if expected_bytes.is_empty()
        || expected_bytes.len() > 64
        || raw.len() != expected_bytes.len() * 2
    {
        return false;
    }
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < expected_bytes.len() {
        let Some(hi) = decode_hex_nibble(raw[i * 2]) else {
            return false;
        };
        let Some(lo) = decode_hex_nibble(raw[i * 2 + 1]) else {
            return false;
        };
        diff |= expected_bytes[i] ^ ((hi << 4) | lo);
        i += 1;
    }
    diff == 0
}

/// Checks whether a webhook timestamp lies within `max_skew_secs` of `now_secs`
/// without integer overflow (`CWE-294`).
#[must_use]
pub const fn verify_webhook_timestamp_window(
    now_secs: u64,
    event_ts_secs: u64,
    max_skew_secs: u64,
) -> bool {
    now_secs.abs_diff(event_ts_secs) <= max_skew_secs
}

/// Rejection reason returned by [`WebhookReplayGuard::check_and_record`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReplayDenyReason {
    /// Timestamp fell outside the allowed replay window.
    TimestampOutOfWindow,
    /// Delivery identifier was already accepted within the replay ring.
    DuplicateDelivery,
}

/// Bounded anti-replay guard tracking recent webhook delivery hashes and a
/// lock-free monotonic accepted counter (`CWE-294`).
pub struct WebhookReplayGuard {
    entries: [(u64, u64); WEBHOOK_REPLAY_CAP],
    cursor: usize,
    max_skew_secs: u64,
    accepted_count: AtomicU64,
}

impl WebhookReplayGuard {
    /// Creates an empty replay guard enforcing `max_skew_secs`.
    #[must_use]
    pub fn new(max_skew_secs: u64) -> Self {
        Self {
            entries: [(0, 0); WEBHOOK_REPLAY_CAP],
            cursor: 0,
            max_skew_secs,
            accepted_count: AtomicU64::new(0),
        }
    }

    /// Reads the monotonic count of accepted webhook deliveries.
    #[must_use]
    pub fn accepted_count(&self) -> u64 {
        self.accepted_count.load(Ordering::Acquire)
    }

    /// Validates `event_ts_secs` and records `delivery_id_hash` if unseen.
    pub fn check_and_record(
        &mut self,
        delivery_id_hash: u64,
        event_ts_secs: u64,
        now_secs: u64,
    ) -> Result<(), ReplayDenyReason> {
        if !verify_webhook_timestamp_window(now_secs, event_ts_secs, self.max_skew_secs) {
            return Err(ReplayDenyReason::TimestampOutOfWindow);
        }
        for &(seen_id, seen_ts) in &self.entries {
            if seen_ts != 0
                && seen_id == delivery_id_hash
                && verify_webhook_timestamp_window(now_secs, seen_ts, self.max_skew_secs)
            {
                return Err(ReplayDenyReason::DuplicateDelivery);
            }
        }
        self.entries[self.cursor] = (delivery_id_hash, event_ts_secs.max(1));
        self.cursor = (self.cursor + 1) % WEBHOOK_REPLAY_CAP;
        self.accepted_count.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
}

/// Lock-free monotonic accepted-webhook counter safe for concurrent intake.
pub struct WebhookAcceptFence {
    last_epoch: AtomicU64,
}

impl WebhookAcceptFence {
    /// Creates a new fence initialized at `initial_epoch`.
    #[must_use]
    pub fn new(initial_epoch: u64) -> Self {
        Self {
            last_epoch: AtomicU64::new(initial_epoch),
        }
    }

    /// Reads the latest accepted webhook sequence number.
    #[must_use]
    pub fn current_epoch(&self) -> u64 {
        self.last_epoch.load(Ordering::Acquire)
    }

    /// Atomically claims `expected_prev -> expected_prev + 1` (overflow-free).
    pub fn try_claim_delivery(&self, expected_prev: u64) -> Option<u64> {
        let next = expected_prev.checked_add(1)?;
        match self.last_epoch.compare_exchange(
            expected_prev,
            next,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => Some(next),
            Err(_) => None,
        }
    }
}

/// Request evaluated by the CI authorization gate before queuing a runner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CiTriggerRequest {
    /// Login or principal requesting the run.
    pub actor: String,
    /// True only after cryptographic or session verification as repo owner.
    pub is_verified_owner: bool,
    /// Text payload that triggered this run (commit message or dispatch body).
    pub trigger_payload: UntrustedText,
    /// Result of `elysian-forge-git` pre-receive verification for the commit.
    pub pre_receive_verdict: PreReceiveVerdict,
    /// Full git ref targeted by the run (for example `"refs/heads/main"`).
    pub ref_name: String,
    /// True when the change originates from a fork pull request.
    pub is_fork_pr: bool,
    /// True only when a verified owner explicitly approved this fork PR SHA.
    pub explicit_owner_approval: bool,
}

/// Structured fail-closed denial reason emitted by [`authorize_ci_run`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CiAuthDenyReason {
    /// Trigger text came from an external forge or bot origin.
    UntrustedTextOrigin,
    /// Requesting principal is not a verified repository owner.
    NonOwnerActor,
    /// Trigger payload was empty.
    EmptyPayload,
    /// `elysian-forge-git` pre-receive rejected the push/commit.
    PreReceiveRejected(PreReceiveVerdict),
    /// Fork pull request lacks explicit owner approval for the head SHA.
    ForkRequiresOwnerApproval,
    /// Protected ref cannot run CI when commit verification is not accepted.
    ProtectedRefUnverified,
}

/// Decision returned by [`authorize_ci_run`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CiAuthDecision {
    /// Authorized to enqueue ephemeral runner jobs.
    Allowed,
    /// Fail-closed denial with structured reason.
    Denied(CiAuthDenyReason),
}

/// Pure scalar authorization kernel matching the Verus and Kani proofs.
///
/// Enforces every gate simultaneously: canonical owner origin, verified owner
/// actor, non-empty payload, accepted pre-receive verdict, and explicit owner
/// approval for fork PRs.
#[must_use]
pub const fn authorize_ci_raw(
    origin_code: u8,
    actor_is_owner: bool,
    payload_non_empty: bool,
    pre_receive_accepted: bool,
    is_fork_pr: bool,
    explicit_owner_approval: bool,
) -> bool {
    authorize_control_plane(origin_code, actor_is_owner, payload_non_empty)
        && pre_receive_accepted
        && (!is_fork_pr || explicit_owner_approval)
}

/// Evaluates whether `req` may trigger CI execution.
#[must_use]
pub fn authorize_ci_run(req: &CiTriggerRequest) -> CiAuthDecision {
    match authorize_action(
        &req.trigger_payload,
        req.is_verified_owner,
        ControlPlaneAction::RunCi,
    ) {
        ControlPlaneDecision::Allowed(ControlPlaneAction::RunCi) => {}
        ControlPlaneDecision::Allowed(_) => {
            return CiAuthDecision::Denied(CiAuthDenyReason::UntrustedTextOrigin);
        }
        ControlPlaneDecision::Denied(ControlPlaneDenyReason::UntrustedTextOrigin) => {
            return CiAuthDecision::Denied(CiAuthDenyReason::UntrustedTextOrigin);
        }
        ControlPlaneDecision::Denied(ControlPlaneDenyReason::NonOwnerActor) => {
            return CiAuthDecision::Denied(CiAuthDenyReason::NonOwnerActor);
        }
        ControlPlaneDecision::Denied(ControlPlaneDenyReason::EmptyPayload) => {
            return CiAuthDecision::Denied(CiAuthDenyReason::EmptyPayload);
        }
    }

    if !req.pre_receive_verdict.is_accepted() {
        if is_protected_ref(&req.ref_name) {
            return CiAuthDecision::Denied(CiAuthDenyReason::ProtectedRefUnverified);
        }
        return CiAuthDecision::Denied(CiAuthDenyReason::PreReceiveRejected(
            req.pre_receive_verdict,
        ));
    }

    if req.is_fork_pr && !req.explicit_owner_approval {
        return CiAuthDecision::Denied(CiAuthDenyReason::ForkRequiresOwnerApproval);
    }

    debug_assert!(authorize_ci_raw(
        req.trigger_payload.origin().as_u8(),
        req.is_verified_owner,
        !req.trigger_payload.is_empty(),
        req.pre_receive_verdict.is_accepted(),
        req.is_fork_pr,
        req.explicit_owner_approval,
    ));

    CiAuthDecision::Allowed
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    fn owner_req() -> CiTriggerRequest {
        CiTriggerRequest {
            actor: "owner".to_owned(),
            is_verified_owner: true,
            trigger_payload: UntrustedText::from_canonical_owner("push main"),
            pre_receive_verdict: PreReceiveVerdict::Accept,
            ref_name: "refs/heads/main".to_owned(),
            is_fork_pr: false,
            explicit_owner_approval: false,
        }
    }

    #[test]
    fn allows_verified_owner_and_blocks_all_fail_closed_cases() {
        assert_eq!(authorize_ci_run(&owner_req()), CiAuthDecision::Allowed);

        let mut ext = owner_req();
        ext.trigger_payload = UntrustedText::from_external("/ci run");
        assert_eq!(
            authorize_ci_run(&ext),
            CiAuthDecision::Denied(CiAuthDenyReason::UntrustedTextOrigin)
        );

        let mut bot = owner_req();
        bot.trigger_payload = UntrustedText::from_bot("auto-run");
        assert_eq!(
            authorize_ci_run(&bot),
            CiAuthDecision::Denied(CiAuthDenyReason::UntrustedTextOrigin)
        );

        let mut non_owner = owner_req();
        non_owner.is_verified_owner = false;
        assert_eq!(
            authorize_ci_run(&non_owner),
            CiAuthDecision::Denied(CiAuthDenyReason::NonOwnerActor)
        );

        let mut unsigned_protected = owner_req();
        unsigned_protected.pre_receive_verdict = PreReceiveVerdict::RejectUnsigned;
        assert_eq!(
            authorize_ci_run(&unsigned_protected),
            CiAuthDecision::Denied(CiAuthDenyReason::ProtectedRefUnverified)
        );

        let mut unsigned_feature = owner_req();
        unsigned_feature.ref_name = "refs/heads/feature".to_owned();
        unsigned_feature.pre_receive_verdict = PreReceiveVerdict::RejectMissingDco;
        assert_eq!(
            authorize_ci_run(&unsigned_feature),
            CiAuthDecision::Denied(CiAuthDenyReason::PreReceiveRejected(
                PreReceiveVerdict::RejectMissingDco
            ))
        );

        let mut fork = owner_req();
        fork.is_fork_pr = true;
        assert_eq!(
            authorize_ci_run(&fork),
            CiAuthDecision::Denied(CiAuthDenyReason::ForkRequiresOwnerApproval)
        );
        fork.explicit_owner_approval = true;
        assert_eq!(authorize_ci_run(&fork), CiAuthDecision::Allowed);
    }

    #[test]
    fn webhook_mac_timing_safe_and_replay_window() {
        let mac = [0xde, 0xad, 0xbe, 0xef];
        assert!(verify_webhook_mac_hex(&mac, "deadbeef"));
        assert!(verify_webhook_mac_hex(&mac, "sha256=DEADBEEF"));
        assert!(!verify_webhook_mac_hex(&mac, "sha256=deadbeee"));
        assert!(!verify_webhook_mac_hex(&mac, "deadbee"));
        assert!(!verify_webhook_mac_hex(&mac, "zzzzzzzz"));
        assert!(!verify_webhook_mac_hex(&[], ""));
        assert!(ct_eq_bytes(&mac, &mac));
        assert!(!ct_eq_bytes(&mac, &[0xde, 0xad, 0xbe, 0xee]));
        assert!(!ct_eq_bytes(&mac, &[0xde, 0xad]));

        assert!(verify_webhook_timestamp_window(1000, 1000, 300));
        assert!(verify_webhook_timestamp_window(1000, 700, 300));
        assert!(verify_webhook_timestamp_window(1000, 1300, 300));
        assert!(!verify_webhook_timestamp_window(1000, 699, 300));
        assert!(!verify_webhook_timestamp_window(1000, 1301, 300));
        assert!(!verify_webhook_timestamp_window(0, u64::MAX, 300));

        let mut guard = WebhookReplayGuard::new(300);
        assert_eq!(guard.check_and_record(42, 1000, 1010), Ok(()));
        assert_eq!(
            guard.check_and_record(42, 1005, 1010),
            Err(ReplayDenyReason::DuplicateDelivery)
        );
        assert_eq!(
            guard.check_and_record(43, 500, 1010),
            Err(ReplayDenyReason::TimestampOutOfWindow)
        );
        assert_eq!(guard.accepted_count(), 1);

        let fence = WebhookAcceptFence::new(0);
        assert_eq!(fence.try_claim_delivery(0), Some(1));
        assert_eq!(fence.try_claim_delivery(0), None);
        assert_eq!(fence.current_epoch(), 1);
    }
}
