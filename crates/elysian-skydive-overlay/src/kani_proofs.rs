//! Zero-`kani::assume` bounded formal verification harnesses for `elysian-skydive-overlay`.

use elysian_agent_guardrails::{ApprovalToken, CapSet, Capability, KillSwitch};

use crate::OverlayError;
use crate::execute::{ExecuteAction, ExecuteController, ExecuteRequest, UinputEvent};
use crate::guide::authorize_guide_input;
use crate::panel::OverlayMode;
use crate::stream::{
    AccessibilityPrefs, MAX_BARGE_IN_MS, SessionEnvironment, SessionHandoffBundle,
    StreamCoordinator, handoff_liveusb_to_installed,
};

#[kani::proof]
fn kani_guide_mode_never_permits_input_injection() {
    let is_execute: bool = kani::any();
    let mode = if is_execute {
        OverlayMode::Execute
    } else {
        OverlayMode::Guide
    };
    let res = authorize_guide_input(mode);
    match mode {
        OverlayMode::Guide => assert_eq!(res, Err(OverlayError::GuideModeForbidsInput)),
        OverlayMode::Execute => assert_eq!(res, Ok(())),
    }
}

#[kani::proof]
fn kani_kill_switch_always_blocks_execute() {
    let ks = KillSwitch::new();
    ks.trip();
    let has_cap: bool = kani::any();
    let caps = if has_cap { CapSet::ALL } else { CapSet::EMPTY };
    let mut ctrl = ExecuteController::new(caps);
    let res = ctrl.authorize_and_record(
        ExecuteRequest {
            mode: OverlayMode::Execute,
            action: ExecuteAction::Uinput(UinputEvent::ButtonClick {
                button_code: kani::any(),
            }),
            action_digest: kani::any(),
            hitl_token: Some(ApprovalToken {
                token_id: kani::any(),
                action_digest: kani::any(),
                approved_caps: CapSet::ALL,
                expires_at_tick: u64::MAX,
            }),
            now_tick: 0,
            expected_epoch: 0,
        },
        &ks,
    );
    assert_eq!(
        res,
        Err(OverlayError::Guardrail(
            elysian_agent_guardrails::GuardrailError::KillSwitchEngaged
        ))
    );
}

#[kani::proof]
fn kani_execute_input_inject_requires_cap_and_hitl() {
    let ks = KillSwitch::new();
    let grant_inj: bool = kani::any();
    let give_token: bool = kani::any();
    let granted = if grant_inj {
        CapSet::singleton(Capability::InputInject)
    } else {
        CapSet::singleton(Capability::ReadOnly)
    };
    let mut ctrl = ExecuteController::new(granted);
    let hitl_token = if give_token {
        Some(ApprovalToken {
            token_id: 1,
            action_digest: 42,
            approved_caps: CapSet::singleton(Capability::InputInject),
            expires_at_tick: 100,
        })
    } else {
        None
    };
    let res = ctrl.authorize_and_record(
        ExecuteRequest {
            mode: OverlayMode::Execute,
            action: ExecuteAction::Uinput(UinputEvent::KeyTap { key_code: 30 }),
            action_digest: 42,
            hitl_token,
            now_tick: 10,
            expected_epoch: 0,
        },
        &ks,
    );
    if !grant_inj || !give_token {
        assert!(res.is_err());
    } else {
        assert!(res.is_ok());
    }
}

#[kani::proof]
fn kani_barge_in_enforces_sub_100ms_and_epoch_advance() {
    let ks = KillSwitch::new();
    let coord = StreamCoordinator::new();
    let latency_ms: u32 = kani::any();
    let res = coord.barge_in(&ks, latency_ms);
    if latency_ms > MAX_BARGE_IN_MS {
        assert_eq!(
            res,
            Err(OverlayError::BargeInDeadlineExceeded { latency_ms })
        );
    } else {
        assert_eq!(res, Ok(1));
        assert_eq!(coord.current_epoch(), 1);
    }
}

#[kani::proof]
fn kani_handoff_preserves_thread_a11y_and_resets_to_guide() {
    let from_live: bool = kani::any();
    let network_req: bool = kani::any();
    let session_id: u64 = kani::any();
    let turns: u32 = kani::any();
    let a11y = AccessibilityPrefs {
        high_contrast: kani::any(),
        font_scale_pct: kani::any(),
        screen_reader: kani::any(),
        reduced_motion: kani::any(),
        captions_enabled: kani::any(),
    };
    let src = SessionHandoffBundle {
        env: if from_live {
            SessionEnvironment::LiveUsb
        } else {
            SessionEnvironment::InstalledDesktop
        },
        session_id,
        thread_turn_count: turns,
        provider_id: kani::any(),
        route_generation: kani::any(),
        a11y,
        network_required: network_req,
        mode: if kani::any() {
            OverlayMode::Execute
        } else {
            OverlayMode::Guide
        },
    };
    let res = handoff_liveusb_to_installed(src);
    match res {
        Ok(dst) => {
            assert!(from_live);
            assert!(!network_req);
            assert!(session_id != 0);
            assert_eq!(dst.env, SessionEnvironment::InstalledDesktop);
            assert_eq!(dst.session_id, session_id);
            assert_eq!(dst.thread_turn_count, turns);
            assert_eq!(dst.a11y, a11y);
            assert!(!dst.network_required);
            assert_eq!(dst.mode, OverlayMode::Guide);
        }
        Err(_) => {
            assert!(!from_live || network_req || session_id == 0);
        }
    }
}
