// Unbounded Verus SMT proofs for the Skydive-parity LiveUSB-to-desktop
// agentic harness (DAB-1361).

use vstd::prelude::*;

verus! {

pub const MAX_DICTATION_BYTES: usize = 16384;
pub const MAX_HARNESS_BARGE_IN_MS: u32 = 100;
pub const HARNESS_LIVE_USB: u8 = 0;
pub const HARNESS_INSTALLED_DESKTOP: u8 = 1;
pub const HARNESS_READY: u8 = 2;
pub const HARNESS_ACTIVE_TURN: u8 = 3;
pub const HARNESS_BARGE_IN_PREEMPTED: u8 = 4;
pub const HARNESS_KILLED: u8 = 5;

pub open spec fn spec_valid_harness_transition(from: u8, to: u8) -> bool {
    if from == HARNESS_KILLED || from > HARNESS_KILLED || to > HARNESS_KILLED {
        false
    } else if to == HARNESS_KILLED {
        true
    } else {
        (from == HARNESS_LIVE_USB && to == HARNESS_INSTALLED_DESKTOP)
            || (from == HARNESS_LIVE_USB && to == HARNESS_READY)
            || (from == HARNESS_INSTALLED_DESKTOP && to == HARNESS_READY)
            || (from == HARNESS_READY && to == HARNESS_ACTIVE_TURN)
            || (from == HARNESS_ACTIVE_TURN && to == HARNESS_READY)
            || (from == HARNESS_ACTIVE_TURN && to == HARNESS_BARGE_IN_PREEMPTED)
            || (from == HARNESS_BARGE_IN_PREEMPTED && to == HARNESS_READY)
    }
}

pub open spec fn spec_voice_action_authorized(
    phase: u8,
    killed: bool,
    expected_epoch: u64,
    observed_epoch: u64,
    has_caps: bool,
    has_hitl_token: bool,
) -> bool {
    phase == HARNESS_ACTIVE_TURN
        && !killed
        && expected_epoch == observed_epoch
        && has_caps
        && has_hitl_token
}

pub open spec fn spec_barge_in_within_sla(latency_ms: u32) -> bool {
    latency_ms <= MAX_HARNESS_BARGE_IN_MS
}

pub open spec fn spec_dictation_len_ok(len: usize) -> bool {
    len <= MAX_DICTATION_BYTES
}

proof fn lemma_killed_is_absorbing(to: u8)
    ensures
        !spec_valid_harness_transition(HARNESS_KILLED, to),
{
}

proof fn lemma_out_of_range_from_rejected(from: u8, to: u8)
    requires
        from > HARNESS_KILLED,
    ensures
        !spec_valid_harness_transition(from, to),
{
}

proof fn lemma_out_of_range_to_rejected(from: u8, to: u8)
    requires
        to > HARNESS_KILLED,
    ensures
        !spec_valid_harness_transition(from, to),
{
}

proof fn lemma_any_live_state_can_emergency_kill(from: u8)
    requires
        from < HARNESS_KILLED,
    ensures
        spec_valid_harness_transition(from, HARNESS_KILLED),
{
}

proof fn lemma_liveusb_cannot_jump_directly_to_active()
    ensures
        !spec_valid_harness_transition(HARNESS_LIVE_USB, HARNESS_ACTIVE_TURN),
        !spec_valid_harness_transition(HARNESS_INSTALLED_DESKTOP, HARNESS_ACTIVE_TURN),
{
}

proof fn lemma_barge_in_cannot_jump_directly_to_active()
    ensures
        !spec_valid_harness_transition(HARNESS_BARGE_IN_PREEMPTED, HARNESS_ACTIVE_TURN),
        spec_valid_harness_transition(HARNESS_BARGE_IN_PREEMPTED, HARNESS_READY),
{
}

proof fn lemma_voice_action_requires_active_phase(
    phase: u8,
    killed: bool,
    e1: u64,
    e2: u64,
    has_caps: bool,
    has_tok: bool,
)
    requires
        spec_voice_action_authorized(phase, killed, e1, e2, has_caps, has_tok),
    ensures
        phase == HARNESS_ACTIVE_TURN,
{
}

proof fn lemma_voice_action_requires_not_killed(
    phase: u8,
    killed: bool,
    e1: u64,
    e2: u64,
    has_caps: bool,
    has_tok: bool,
)
    requires
        spec_voice_action_authorized(phase, killed, e1, e2, has_caps, has_tok),
    ensures
        !killed,
{
}

proof fn lemma_voice_action_requires_matching_epoch(
    phase: u8,
    killed: bool,
    e1: u64,
    e2: u64,
    has_caps: bool,
    has_tok: bool,
)
    requires
        spec_voice_action_authorized(phase, killed, e1, e2, has_caps, has_tok),
    ensures
        e1 == e2,
{
}

proof fn lemma_voice_action_requires_caps_and_hitl(
    phase: u8,
    killed: bool,
    e1: u64,
    e2: u64,
    has_caps: bool,
    has_tok: bool,
)
    requires
        spec_voice_action_authorized(phase, killed, e1, e2, has_caps, has_tok),
    ensures
        has_caps && has_tok,
{
}

proof fn lemma_stale_epoch_always_denied(phase: u8, killed: bool, e1: u64, e2: u64, c: bool, t: bool)
    requires
        e1 != e2,
    ensures
        !spec_voice_action_authorized(phase, killed, e1, e2, c, t),
{
}

proof fn lemma_barge_in_sla_monotone(a: u32, b: u32)
    requires
        a <= b,
        spec_barge_in_within_sla(b),
    ensures
        spec_barge_in_within_sla(a),
{
}

proof fn lemma_dictation_len_monotone(a: usize, b: usize)
    requires
        a <= b,
        spec_dictation_len_ok(b),
    ensures
        spec_dictation_len_ok(a),
{
}

proof fn lemma_witness_non_vacuous()
    ensures
        spec_valid_harness_transition(HARNESS_LIVE_USB, HARNESS_INSTALLED_DESKTOP),
        spec_valid_harness_transition(HARNESS_INSTALLED_DESKTOP, HARNESS_READY),
        spec_valid_harness_transition(HARNESS_READY, HARNESS_ACTIVE_TURN),
        spec_valid_harness_transition(HARNESS_ACTIVE_TURN, HARNESS_BARGE_IN_PREEMPTED),
        spec_voice_action_authorized(HARNESS_ACTIVE_TURN, false, 3, 3, true, true),
        spec_barge_in_within_sla(50),
        !spec_barge_in_within_sla(101),
        spec_dictation_len_ok(1024),
        !spec_dictation_len_ok(20000),
{
}

fn main() {}

} // verus!
