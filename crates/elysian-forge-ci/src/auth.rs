//! Fail-closed owner-only authorization gate for CI workflow triggers.
//!
//! Reuses [`elysian_forge_schema::untrusted`] and
//! [`elysian_forge_git::policy`] so external or bot text, rejected pushes,
//! unsigned protected-ref updates, and unapproved fork PRs can never dispatch
//! an ephemeral runner.

use elysian_forge_git::policy::{PreReceiveVerdict, is_protected_ref};
use elysian_forge_schema::untrusted::{
    ControlPlaneAction, ControlPlaneDecision, ControlPlaneDenyReason, UntrustedText,
    authorize_action, authorize_control_plane,
};

/// Maximum number of owner principals held in a static CI allowlist.
pub const MAX_ALLOWED_OWNERS: usize = 16;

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
}
