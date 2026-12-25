//! Zero-`kani::assume` Kani formal verification harnesses for
//! `elysian-acp-agent` (`DAB-1058`, `DAB-1055`).

use crate::approval::compute_diff_digest;
use crate::mcp::mcp_tool_call_permitted;
use crate::protocol::{ACP_STATE_CLOSED, acp_transition_valid};
use crate::runtime::stream_allowed;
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
