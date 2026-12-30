//! Zero-`kani::assume` Kani formal verification harnesses for
//! `elysian-acp-agent` (`DAB-1058`, `DAB-1055`).

use crate::approval::compute_diff_digest;
use crate::mcp::mcp_tool_call_permitted;
use crate::protocol::{ACP_STATE_CLOSED, acp_transition_valid};
use crate::runtime::stream_allowed;
use crate::skydive_harness::{
    HARNESS_ACTIVE_TURN, HARNESS_KILLED, is_valid_harness_transition, is_voice_action_authorized,
};
use elysian_agent_guardrails::CapSet;

#[kani::proof]
fn kani_acp_transition_closed_is_absorbing() {
    let to: u8 = kani::any();
    assert!(!acp_transition_valid(ACP_STATE_CLOSED, to));

    let from: u8 = kani::any();
    if from > ACP_STATE_CLOSED || to > ACP_STATE_CLOSED {
        assert!(!acp_transition_valid(from, to));
    }
}

#[kani::proof]
fn kani_mcp_high_stakes_requires_token_and_caps() {
    let granted: u8 = kani::any();
    let required: u8 = kani::any();
    let high_stakes: bool = kani::any();
    let has_token: bool = kani::any();

    let ok = mcp_tool_call_permitted(granted, required, high_stakes, has_token);
    if ok {
        assert_eq!(granted & required, required);
        if high_stakes {
            assert!(has_token);
        }
    }
    if high_stakes && !has_token {
        assert!(!ok);
    }
}

#[kani::proof]
fn kani_stream_fence_fails_closed_on_kill_or_barge_in() {
    let killed: bool = kani::any();
    let expected: u64 = kani::any();
    let observed: u64 = kani::any();

    let allowed = stream_allowed(killed, expected, observed);
    assert_eq!(allowed, !killed && expected == observed);
    if killed || expected != observed {
        assert!(!allowed);
    }
}

#[kani::proof]
fn kani_diff_digest_deterministic_and_cap_sensitive() {
    let bits_a: u8 = kani::any();
    let bits_b: u8 = kani::any();
    let caps_a = CapSet::from_bits_truncate(bits_a);
    let caps_b = CapSet::from_bits_truncate(bits_b);

    let d1 = compute_diff_digest("", "", caps_a);
    let d2 = compute_diff_digest("", "", caps_a);
    assert_eq!(d1, d2);

    if caps_a.bits() != caps_b.bits() {
        let d3 = compute_diff_digest("", "", caps_b);
        assert_ne!(d1, d3);
    }
}

#[kani::proof]
fn kani_harness_transition_killed_absorbing() {
    let from: u8 = kani::any();
    let to: u8 = kani::any();
    assert!(!is_valid_harness_transition(HARNESS_KILLED, to));
    if from > HARNESS_KILLED || to > HARNESS_KILLED {
        assert!(!is_valid_harness_transition(from, to));
    }
    if from < HARNESS_KILLED {
        assert!(is_valid_harness_transition(from, HARNESS_KILLED));
    }
}

#[kani::proof]
fn kani_harness_voice_action_requires_alive_and_caps() {
    let phase: u8 = kani::any();
    let killed: bool = kani::any();
    let expected: u64 = kani::any();
    let observed: u64 = kani::any();
    let has_caps: bool = kani::any();
    let has_hitl_token: bool = kani::any();

    let ok =
        is_voice_action_authorized(phase, killed, expected, observed, has_caps, has_hitl_token);
    if ok {
        assert_eq!(phase, HARNESS_ACTIVE_TURN);
        assert!(!killed);
        assert_eq!(expected, observed);
        assert!(has_caps);
        assert!(has_hitl_token);
    }
    if killed || !has_caps || !has_hitl_token || expected != observed {
        assert!(!ok);
    }
}

#[kani::proof]
fn kani_dual_mcp_shadow_blocks_all_outbound_writes() {
    use crate::dual_mcp::dual_mcp_op_permitted;
    let shadow_mode: bool = kani::any();
    let transport_enabled: bool = kani::any();
    let backend: u8 = kani::any();
    let op_class: u8 = kani::any();

    let ok = dual_mcp_op_permitted(shadow_mode, transport_enabled, backend, op_class);
    if ok {
        assert!(backend <= 1);
        assert!(op_class <= 2);
    }
    if op_class == 2 && (shadow_mode || !transport_enabled) {
        assert!(!ok);
    }
    if op_class == 1 && backend != 1 {
        assert!(!ok);
    }
}
