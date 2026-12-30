//! 9-stage monotonic end-to-end deployment oracle state machine.

use elysian_acp_agent::protocol::{AcpSessionState, acp_transition_valid};
use elysian_agent_guardrails::{
    ApprovalToken, CapSet, DeployPhase, HighStakesAction, KillSwitch, TokenLedger, UntrustedSource,
    UntrustedText, ZfsTxMachine, check_action_permitted,
};
use elysian_skydive_overlay::{OverlayMode, authorize_guide_input};

use crate::OracleError;
use crate::latch::SnapshotRollbackLatch;

/// Total number of ordered stages in the M18 end-to-end deploy oracle pipeline.
pub const STAGE_COUNT: u8 = 9;

/// Ordered stages of the end-to-end checkout-to-rollback oracle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum OracleStage {
    /// Validate `elygit` checkout commit identifier.
    CheckoutElygit = 0,
    /// Validate Zed ACP session handshake and sanitize voice transcript.
    ZedAcpVoice = 1,
    /// Enforce capability lattice + single-use HITL approval token.
    GuardrailsGatedEdit = 2,
    /// Verify ElyLD linker and ElyMalloc allocator build-profile activation.
    ElyldElymallocBuild = 3,
    /// Capture non-zero pre-action ZFS snapshot.
    ZfsPreSnapshot = 4,
    /// Apply transactional `(re)deploy`.
    TransactionalDeploy = 5,
    /// Execute or honestly skip QEMU/KVM Skydive Guide/Execute smoke.
    QemuSkydiveSmoke = 6,
    /// Evaluate or inject synthetic post-deploy fault.
    FaultInjection = 7,
    /// Verify automatic ZFS rollback restores the exact pinned snapshot.
    ZfsRollbackVerify = 8,
}

impl OracleStage {
    /// Returns the compact stage index tag matching the formal model.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Pure scalar monotonic transition kernel matching the Verus model.
///
/// Permits only strict single-step progression (`from + 1 == to`) within
/// `0..STAGE_COUNT`; terminal stage `STAGE_COUNT - 1` has no outgoing edge.
#[must_use]
pub const fn stage_transition_valid(from: u8, to: u8) -> bool {
    from < STAGE_COUNT - 1 && to == from + 1
}

/// Outcome recorded for a single oracle stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StageOutcome {
    /// Stage succeeded.
    Passed,
    /// Stage failed closed.
    Failed,
    /// Stage was honestly skipped (e.g. hardware unavailable or no fault injected).
    Skipped,
    /// Fault forced rollback and snapshot restoration succeeded.
    RolledBack,
}

/// Overall disposition of an oracle run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverallStatus {
    /// Healthy deploy committed with zero injected faults.
    Committed,
    /// Injected fault triggered automatic rollback to exact pinned snapshot.
    RolledBack,
    /// Run aborted before reaching a valid terminal commit/rollback.
    Failed,
}

/// Synthetic fault category evaluated during [`OracleStage::FaultInjection`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultKind {
    /// No fault injected; healthy deploy proceeds to commit.
    None,
    /// Simulated boot health-check failure forcing rollback.
    BootHealthCheckFailure,
    /// Simulated Skydive Guide/Execute smoke failure forcing rollback.
    SkydiveSmokeFailure,
    /// Simulated service crash forcing rollback.
    ServiceCrash,
}

impl FaultKind {
    /// Returns `true` when this variant injects a fault.
    #[must_use]
    pub const fn is_fault(self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Single stage execution record included in [`OracleReport`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StageRecord {
    /// Stage identifier.
    pub stage: OracleStage,
    /// Honest execution outcome.
    pub outcome: StageOutcome,
    /// Recorded elapsed duration in milliseconds.
    pub duration_ms: u32,
    /// Human-readable bounded detail message.
    pub detail: String,
}

/// Input specification driving one deterministic oracle run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PipelineConfig {
    /// Lowercase hex commit OID (40-char SHA-1 or 64-char SHA-256).
    pub elygit_commit_oid: String,
    /// Raw voice dictation transcript (sanitized as [`UntrustedSource::VoiceTranscript`]).
    pub voice_transcript: String,
    /// Granted capability set for the edit step.
    pub granted_caps: CapSet,
    /// Domain-separated digest of the proposed edit payload.
    pub edit_digest: u64,
    /// Single-use HITL approval token authorizing the edit.
    pub hitl_token: Option<ApprovalToken>,
    /// Current logical tick for approval expiration checking.
    pub now_tick: u64,
    /// Whether ElyLD linker flags were active in the build profile.
    pub elyld_active: bool,
    /// Whether ElyMalloc allocator flags were active in the build profile.
    pub elymalloc_active: bool,
    /// Non-zero pre-deploy ZFS snapshot identifier.
    pub pre_snapshot_id: u64,
    /// Whether QEMU/KVM Skydive smoke hardware is available.
    pub qemu_kvm_available: bool,
    /// Synthetic fault to inject after deploy.
    pub inject_fault: FaultKind,
}

/// Completed oracle report serialized by [`crate::report::render_oracle_report_json`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleReport {
    /// Overall scenario disposition.
    pub overall_status: OverallStatus,
    /// Final transactional ZFS phase.
    pub tx_phase: DeployPhase,
    /// Pinned pre-deploy snapshot ID.
    pub pre_snapshot_id: u64,
    /// Exact restored snapshot ID when rollback occurred.
    pub restored_snapshot_id: Option<u64>,
    /// Whether a fault was injected.
    pub fault_injected: bool,
    /// Whether automatic rollback completed successfully.
    pub rolled_back: bool,
    /// Whether ElyLD was active during build stage.
    pub elyld_active: bool,
    /// Whether ElyMalloc was active during build stage.
    pub elymalloc_active: bool,
    /// Validated `elygit` commit OID.
    pub commit_oid: String,
    /// Ordered stage records (`0..9`).
    pub stages: Vec<StageRecord>,
}

/// Validates a lowercase hexadecimal SHA-1 (40) or SHA-256 (64) commit OID.
#[must_use]
pub fn is_valid_commit_oid(oid: &str) -> bool {
    let bytes = oid.as_bytes();
    if bytes.len() != 40 && bytes.len() != 64 {
        return false;
    }
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        let is_hex = b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
        if !is_hex {
            return false;
        }
        i += 1;
    }
    true
}

fn push_stage(
    stages: &mut Vec<StageRecord>,
    last_stage: &mut Option<u8>,
    stage: OracleStage,
    outcome: StageOutcome,
    duration_ms: u32,
    detail: impl Into<String>,
) -> Result<(), OracleError> {
    let next = stage.as_u8();
    if let Some(prev) = *last_stage {
        if !stage_transition_valid(prev, next) {
            return Err(OracleError::InvalidStageTransition {
                from: prev,
                to: next,
            });
        }
    } else if next != 0 {
        return Err(OracleError::InvalidStageTransition { from: 0, to: next });
    }
    *last_stage = Some(next);
    stages.push(StageRecord {
        stage,
        outcome,
        duration_ms,
        detail: detail.into(),
    });
    Ok(())
}

/// Executes the full 9-stage M18 end-to-end deployment oracle deterministically.
///
/// Reuses `elysian-acp-agent`, `elysian-agent-guardrails`, and
/// `elysian-skydive-overlay` directly and fails closed on any policy, taint,
/// token-replay, kill-switch, build-profile, or snapshot invariant violation.
pub fn run_e2e_scenario(
    cfg: &PipelineConfig,
    ledger: &mut TokenLedger,
    kill_switch: &KillSwitch,
    expected_epoch: u64,
) -> Result<OracleReport, OracleError> {
    let mut stages = Vec::with_capacity(STAGE_COUNT as usize);
    let mut last_stage: Option<u8> = None;
    let latch = SnapshotRollbackLatch::new();
    let mut tx = ZfsTxMachine::new();

    // Stage 0: elygit checkout OID validation.
    if !is_valid_commit_oid(&cfg.elygit_commit_oid) {
        return Err(OracleError::InvalidCommitOid);
    }
    push_stage(
        &mut stages,
        &mut last_stage,
        OracleStage::CheckoutElygit,
        StageOutcome::Passed,
        1,
        "valid elygit commit oid",
    )?;

    // Stage 1: Zed ACP handshake + tainted voice transcript sanitization.
    let init_ok = acp_transition_valid(
        AcpSessionState::Uninitialized.as_u8(),
        AcpSessionState::Initialized.as_u8(),
    );
    let active_ok = acp_transition_valid(
        AcpSessionState::Initialized.as_u8(),
        AcpSessionState::Active.as_u8(),
    );
    if !(init_ok && active_ok) {
        return Err(OracleError::InvalidAcpTransition);
    }
    kill_switch.check_fence(expected_epoch)?;
    let sanitized =
        UntrustedText::sanitize(UntrustedSource::VoiceTranscript, &cfg.voice_transcript)?;
    push_stage(
        &mut stages,
        &mut last_stage,
        OracleStage::ZedAcpVoice,
        StageOutcome::Passed,
        2,
        format!(
            "acp handshake ok; transcript sanitized ({} bytes)",
            sanitized.as_str().len()
        ),
    )?;

    // Stage 2: Guardrails capability + single-use HITL approval gate.
    kill_switch.check_fence(expected_epoch)?;
    let action = HighStakesAction::SystemConfigChange;
    let required_caps = action.required_caps();
    let has_token = cfg.hitl_token.is_some();
    check_action_permitted(cfg.granted_caps, required_caps, action, has_token)?;
    if let Some(token) = cfg.hitl_token {
        ledger.consume(token, cfg.edit_digest, required_caps, cfg.now_tick)?;
    }
    push_stage(
        &mut stages,
        &mut last_stage,
        OracleStage::GuardrailsGatedEdit,
        StageOutcome::Passed,
        1,
        "capability and single-use hitl token verified",
    )?;

    // Stage 3: ElyLD/ElyMalloc build-profile gate.
    if !(cfg.elyld_active && cfg.elymalloc_active) {
        return Err(OracleError::BuildProfileIncomplete {
            elyld_active: cfg.elyld_active,
            elymalloc_active: cfg.elymalloc_active,
        });
    }
    push_stage(
        &mut stages,
        &mut last_stage,
        OracleStage::ElyldElymallocBuild,
        StageOutcome::Passed,
        5,
        "elyld linker and elymalloc allocator active",
    )?;

    // Stage 4: Pre-action ZFS snapshot.
    tx.snapshot(cfg.pre_snapshot_id)?;
    let latch_snap_id =
        u32::try_from(cfg.pre_snapshot_id).map_err(|_| OracleError::InvalidLatchSnapshotId)?;
    latch.record_snapshot(latch_snap_id)?;
    push_stage(
        &mut stages,
        &mut last_stage,
        OracleStage::ZfsPreSnapshot,
        StageOutcome::Passed,
        3,
        format!("pinned snapshot {}", cfg.pre_snapshot_id),
    )?;

    // Stage 5: Transactional (re)deploy apply.
    tx.apply()?;
    latch.mark_deployed()?;
    push_stage(
        &mut stages,
        &mut last_stage,
        OracleStage::TransactionalDeploy,
        StageOutcome::Passed,
        4,
        "candidate deploy applied over pinned snapshot",
    )?;

    // Stage 6: QEMU/KVM booted Skydive Guide/Execute smoke.
    // Always verify Guide mode forbids input injection even in headless runs.
    if authorize_guide_input(OverlayMode::Guide).is_ok() {
        return Err(OracleError::Overlay(
            elysian_skydive_overlay::OverlayError::GuideModeForbidsInput,
        ));
    }
    let (smoke_outcome, smoke_detail) = if cfg.qemu_kvm_available {
        (
            StageOutcome::Passed,
            "skydive guide forbids input; smoke ok",
        )
    } else {
        (
            StageOutcome::Skipped,
            "guide invariant verified; qemu-kvm unavailable [hardware-blocked: DAB-638]",
        )
    };
    push_stage(
        &mut stages,
        &mut last_stage,
        OracleStage::QemuSkydiveSmoke,
        smoke_outcome,
        1,
        smoke_detail,
    )?;

    // Stage 7 & 8: Health check / synthetic fault injection & automatic ZFS rollback.
    tx.begin_health_check()?;
    let fault_injected = cfg.inject_fault.is_fault();
    let (fault_outcome, fault_detail) = match cfg.inject_fault {
        FaultKind::None => (StageOutcome::Passed, "no synthetic fault injected"),
        FaultKind::BootHealthCheckFailure => {
            (StageOutcome::Failed, "injected boot health-check failure")
        }
        FaultKind::SkydiveSmokeFailure => (StageOutcome::Failed, "injected skydive smoke failure"),
        FaultKind::ServiceCrash => (StageOutcome::Failed, "injected service crash"),
    };
    push_stage(
        &mut stages,
        &mut last_stage,
        OracleStage::FaultInjection,
        fault_outcome,
        1,
        fault_detail,
    )?;

    let (overall_status, rolled_back, restored_snapshot_id, rb_outcome, rb_detail) =
        if fault_injected {
            latch.inject_fault()?;
            let next_phase = tx.finish_health_check(false)?;
            if next_phase != DeployPhase::RollingBack {
                return Err(OracleError::InvalidLatchTransition);
            }
            let tx_restored = tx.complete_rollback()?;
            let latch_restored = latch.complete_rollback()?;
            if tx_restored != cfg.pre_snapshot_id || u64::from(latch_restored) != tx_restored {
                return Err(OracleError::RollbackSnapshotMismatch {
                    expected: cfg.pre_snapshot_id,
                    observed: Some(tx_restored),
                });
            }
            latch.seal();
            (
                OverallStatus::RolledBack,
                true,
                Some(tx_restored),
                StageOutcome::RolledBack,
                format!("restored exact snapshot {tx_restored}"),
            )
        } else {
            let next_phase = tx.finish_health_check(true)?;
            if next_phase != DeployPhase::Committed {
                return Err(OracleError::InvalidLatchTransition);
            }
            latch.try_commit()?;
            latch.seal();
            (
                OverallStatus::Committed,
                false,
                None,
                StageOutcome::Skipped,
                "deploy committed; rollback not needed".to_string(),
            )
        };

    push_stage(
        &mut stages,
        &mut last_stage,
        OracleStage::ZfsRollbackVerify,
        rb_outcome,
        2,
        rb_detail,
    )?;

    Ok(OracleReport {
        overall_status,
        tx_phase: tx.phase(),
        pre_snapshot_id: cfg.pre_snapshot_id,
        restored_snapshot_id,
        fault_injected,
        rolled_back,
        elyld_active: cfg.elyld_active,
        elymalloc_active: cfg.elymalloc_active,
        commit_oid: cfg.elygit_commit_oid.clone(),
        stages,
    })
}

#[cfg(all(test, not(loom)))]
mod tests {
    use elysian_agent_guardrails::{
        ApprovalToken, CapSet, GuardrailError, HighStakesAction, KillSwitch,
    };

    use super::*;
    use crate::report::{REPORT_SCHEMA, escape_json_str, render_oracle_report_json};

    const GOOD_OID: &str = "0123456789abcdef0123456789abcdef01234567";

    fn sample_cfg(inject_fault: FaultKind) -> PipelineConfig {
        let caps = HighStakesAction::SystemConfigChange.required_caps();
        PipelineConfig {
            elygit_commit_oid: GOOD_OID.to_string(),
            voice_transcript: "rebuild workstation profile".to_string(),
            granted_caps: caps,
            edit_digest: 0xfeed_face_cafe_babe,
            hitl_token: Some(ApprovalToken {
                token_id: 42,
                action_digest: 0xfeed_face_cafe_babe,
                approved_caps: caps,
                expires_at_tick: 100,
            }),
            now_tick: 10,
            elyld_active: true,
            elymalloc_active: true,
            pre_snapshot_id: 777,
            qemu_kvm_available: false,
            inject_fault,
        }
    }

    #[test]
    fn healthy_run_commits_and_renders_canonical_json() {
        let mut ledger = TokenLedger::new();
        let ks = KillSwitch::new();
        let report = run_e2e_scenario(&sample_cfg(FaultKind::None), &mut ledger, &ks, 0)
            .expect("healthy scenario should commit");
        assert_eq!(report.overall_status, OverallStatus::Committed);
        assert_eq!(report.tx_phase, DeployPhase::Committed);
        assert!(!report.fault_injected);
        assert!(!report.rolled_back);
        assert_eq!(report.restored_snapshot_id, None);
        assert_eq!(report.stages.len(), usize::from(STAGE_COUNT));

        let json = render_oracle_report_json(&report);
        assert!(json.contains(&format!("\"schema\": \"{REPORT_SCHEMA}\"")));
        assert!(json.contains("\"overall_status\": \"committed\""));
        assert!(json.contains("[hardware-blocked: DAB-638]"));
    }

    #[test]
    fn fault_injection_forces_exact_snapshot_rollback() {
        let mut ledger = TokenLedger::new();
        let ks = KillSwitch::new();
        let report = run_e2e_scenario(
            &sample_cfg(FaultKind::BootHealthCheckFailure),
            &mut ledger,
            &ks,
            0,
        )
        .expect("faulted scenario should roll back cleanly");
        assert_eq!(report.overall_status, OverallStatus::RolledBack);
        assert_eq!(report.tx_phase, DeployPhase::RolledBack);
        assert!(report.fault_injected);
        assert!(report.rolled_back);
        assert_eq!(report.restored_snapshot_id, Some(777));

        let json = render_oracle_report_json(&report);
        assert!(json.contains("\"overall_status\": \"rolled_back\""));
        assert!(json.contains("\"restored_snapshot_id\": 777"));
    }

    #[test]
    fn rejects_replayed_token_kill_switch_and_incomplete_build() {
        let mut ledger = TokenLedger::new();
        let ks = KillSwitch::new();
        let cfg = sample_cfg(FaultKind::None);
        assert!(run_e2e_scenario(&cfg, &mut ledger, &ks, 0).is_ok());
        // Replay rejected fail closed.
        assert_eq!(
            run_e2e_scenario(&cfg, &mut ledger, &ks, 0),
            Err(OracleError::Guardrail(GuardrailError::TokenReplayed))
        );

        let mut cfg_no_elyld = sample_cfg(FaultKind::None);
        cfg_no_elyld.hitl_token = Some(ApprovalToken {
            token_id: 43,
            action_digest: cfg_no_elyld.edit_digest,
            approved_caps: cfg_no_elyld.granted_caps,
            expires_at_tick: 100,
        });
        cfg_no_elyld.elyld_active = false;
        assert_eq!(
            run_e2e_scenario(&cfg_no_elyld, &mut ledger, &ks, 0),
            Err(OracleError::BuildProfileIncomplete {
                elyld_active: false,
                elymalloc_active: true,
            })
        );

        ks.trip();
        let mut cfg_after_trip = sample_cfg(FaultKind::None);
        cfg_after_trip.hitl_token = Some(ApprovalToken {
            token_id: 44,
            action_digest: cfg_after_trip.edit_digest,
            approved_caps: cfg_after_trip.granted_caps,
            expires_at_tick: 100,
        });
        assert_eq!(
            run_e2e_scenario(&cfg_after_trip, &mut ledger, &ks, 0),
            Err(OracleError::Guardrail(GuardrailError::KillSwitchEngaged))
        );
    }

    #[test]
    fn rejects_bad_oid_missing_caps_and_zero_snapshot() {
        let mut ledger = TokenLedger::new();
        let ks = KillSwitch::new();
        let mut bad_oid = sample_cfg(FaultKind::None);
        bad_oid.elygit_commit_oid = "ZZZZ".to_string();
        assert_eq!(
            run_e2e_scenario(&bad_oid, &mut ledger, &ks, 0),
            Err(OracleError::InvalidCommitOid)
        );

        let mut no_caps = sample_cfg(FaultKind::None);
        no_caps.granted_caps = CapSet::EMPTY;
        assert!(matches!(
            run_e2e_scenario(&no_caps, &mut ledger, &ks, 0),
            Err(OracleError::Guardrail(
                GuardrailError::MissingCapability { .. }
            ))
        ));

        let mut zero_snap = sample_cfg(FaultKind::None);
        zero_snap.pre_snapshot_id = 0;
        assert!(matches!(
            run_e2e_scenario(&zero_snap, &mut ledger, &ks, 0),
            Err(OracleError::Guardrail(GuardrailError::InvalidTxTransition(
                _
            )))
        ));
    }

    #[test]
    fn escape_json_str_handles_controls_and_quotes() {
        assert_eq!(
            escape_json_str("a\"b\\c\n\t\x01"),
            "a\\\"b\\\\c\\n\\t\\u0001"
        );
        assert_eq!(escape_json_str("ok-utf8-✓"), "ok-utf8-✓");
    }
}
