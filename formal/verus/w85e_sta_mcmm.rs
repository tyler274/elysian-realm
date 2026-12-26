// Standalone Verus formal proofs for elysian-sta (DAB-1443, M26.3).
// Mirrors bounds, slack/WNS/TNS invariants, fail-closed GPU verification,
// power monotonicity, and atomic job latch encoding.

use vstd::prelude::*;

verus! {

pub const MAX_SDC_INPUT_BYTES: usize = 65536;
pub const MAX_SDC_LINES: usize = 2048;
pub const MAX_SDC_TOTAL_TOKENS: usize = 8192;
pub const MAX_SDC_NESTING_DEPTH: usize = 8;
pub const MAX_DERATE_PERMILLE: i64 = 4000;
pub const STA_PHASE_SHIFT: u64 = 8;
pub const MAX_STA_EPOCH: u64 = 0x00ff_ffff_ffff_ffffu64;
pub const STA_PHASE_IDLE: u8 = 0;
pub const STA_PHASE_PARSING: u8 = 1;
pub const STA_PHASE_ANALYZING: u8 = 2;
pub const STA_PHASE_VERIFYING: u8 = 3;
pub const STA_PHASE_VERIFIED: u8 = 4;
pub const STA_PHASE_REJECTED: u8 = 5;
pub const STA_PHASE_FAILED: u8 = 6;

pub open spec fn validate_sdc_bounds_spec(
    input_bytes: nat,
    lines: nat,
    total_tokens: nat,
    max_depth: nat,
) -> bool {
    input_bytes <= MAX_SDC_INPUT_BYTES as nat
        && lines <= MAX_SDC_LINES as nat
        && total_tokens <= MAX_SDC_TOTAL_TOKENS as nat
        && max_depth <= MAX_SDC_NESTING_DEPTH as nat
}

pub open spec fn setup_slack_spec(required_max_ps: int, arrival_max_ps: int) -> int {
    required_max_ps - arrival_max_ps
}

pub open spec fn hold_slack_spec(arrival_min_ps: int, required_min_ps: int) -> int {
    arrival_min_ps - required_min_ps
}

pub open spec fn update_wns_spec(cur_wns: int, slack_ps: int) -> int {
    let base = if cur_wns < 0 { cur_wns } else { 0 };
    if slack_ps < base { slack_ps } else { base }
}

pub open spec fn update_tns_spec(cur_tns: int, slack_ps: int) -> int {
    let base = if cur_tns < 0 { cur_tns } else { 0 };
    if slack_ps < 0 { base + slack_ps } else { base }
}

pub open spec fn gpu_result_matches_cpu_spec(
    expected_wns: int,
    expected_whs: int,
    expected_met: bool,
    cand_wns: int,
    cand_whs: int,
    cand_met: bool,
) -> bool {
    expected_met == (expected_wns == 0 && expected_whs == 0)
        && cand_wns == expected_wns
        && cand_whs == expected_whs
        && cand_met == expected_met
}

pub open spec fn sum_power_spec(dyn_nw: nat, stat_nw: nat, int_nw: nat) -> nat {
    dyn_nw + stat_nw + int_nw
}

pub open spec fn phase_is_absorbing_spec(phase: u8) -> bool {
    phase == STA_PHASE_REJECTED || phase == STA_PHASE_FAILED
}

pub open spec fn phase_can_transition_spec(cur: u8, next: u8) -> bool {
    if phase_is_absorbing_spec(cur) {
        false
    } else {
        (cur == STA_PHASE_IDLE && next == STA_PHASE_PARSING)
            || (cur == STA_PHASE_PARSING && next == STA_PHASE_ANALYZING)
            || (cur == STA_PHASE_ANALYZING && next == STA_PHASE_VERIFYING)
            || (cur == STA_PHASE_VERIFYING && next == STA_PHASE_VERIFIED)
            || (cur <= STA_PHASE_VERIFIED && (next == STA_PHASE_REJECTED || next == STA_PHASE_FAILED))
    }
}

pub open spec fn pack_sta_state_spec(epoch: u64, phase: u8) -> u64 {
    (epoch << STA_PHASE_SHIFT) | (phase as u64)
}

pub open spec fn unpack_epoch_spec(raw: u64) -> u64 {
    raw >> STA_PHASE_SHIFT
}

pub open spec fn unpack_phase_spec(raw: u64) -> u8 {
    (raw & 0xffu64) as u8
}

proof fn lemma_sdc_oversize_rejected(bytes: nat, lines: nat, tokens: nat, depth: nat)
    ensures
        bytes > MAX_SDC_INPUT_BYTES as nat ==> !validate_sdc_bounds_spec(bytes, lines, tokens, depth),
        lines > MAX_SDC_LINES as nat ==> !validate_sdc_bounds_spec(bytes, lines, tokens, depth),
        tokens > MAX_SDC_TOTAL_TOKENS as nat ==> !validate_sdc_bounds_spec(bytes, lines, tokens, depth),
        depth > MAX_SDC_NESTING_DEPTH as nat ==> !validate_sdc_bounds_spec(bytes, lines, tokens, depth),
{
}

proof fn lemma_sdc_boundary_accepted()
    ensures
        validate_sdc_bounds_spec(
            MAX_SDC_INPUT_BYTES as nat,
            MAX_SDC_LINES as nat,
            MAX_SDC_TOTAL_TOKENS as nat,
            MAX_SDC_NESTING_DEPTH as nat,
        ),
{
}

proof fn lemma_slack_sign_characterization(req: int, arr: int)
    ensures
        setup_slack_spec(req, arr) < 0 <==> arr > req,
        hold_slack_spec(arr, req) < 0 <==> arr < req,
{
}

proof fn lemma_wns_monotonic_and_non_positive(cur_wns: int, slack_ps: int)
    ensures
        update_wns_spec(cur_wns, slack_ps) <= 0,
        slack_ps < 0 ==> update_wns_spec(cur_wns, slack_ps) <= slack_ps,
        cur_wns < 0 ==> update_wns_spec(cur_wns, slack_ps) <= cur_wns,
{
}

proof fn lemma_tns_monotonic_and_non_positive(cur_tns: int, slack_ps: int)
    ensures
        update_tns_spec(cur_tns, slack_ps) <= 0,
        cur_tns < 0 ==> update_tns_spec(cur_tns, slack_ps) <= cur_tns,
        slack_ps < 0 ==> update_tns_spec(cur_tns, slack_ps) <= slack_ps,
{
}

proof fn lemma_gpu_gate_rejects_masked_violation(
    expected_wns: int,
    expected_whs: int,
    expected_met: bool,
    cand_wns: int,
    cand_whs: int,
    cand_met: bool,
)
    requires
        expected_wns < 0 || expected_whs < 0,
        cand_met == true,
    ensures
        !gpu_result_matches_cpu_spec(
            expected_wns,
            expected_whs,
            expected_met,
            cand_wns,
            cand_whs,
            cand_met,
        ),
{
}

proof fn lemma_power_sum_monotonic(dyn_nw: nat, stat_nw: nat, int_nw: nat)
    ensures
        sum_power_spec(dyn_nw, stat_nw, int_nw) >= dyn_nw,
        sum_power_spec(dyn_nw, stat_nw, int_nw) >= stat_nw,
        sum_power_spec(dyn_nw, stat_nw, int_nw) >= int_nw,
{
}

proof fn lemma_absorbing_states_block_all_transitions(cur: u8, next: u8)
    requires
        phase_is_absorbing_spec(cur),
    ensures
        !phase_can_transition_spec(cur, next),
{
}

proof fn lemma_idle_cannot_skip_to_verified()
    ensures
        !phase_can_transition_spec(STA_PHASE_IDLE, STA_PHASE_VERIFIED),
        !phase_can_transition_spec(STA_PHASE_PARSING, STA_PHASE_VERIFIED),
        !phase_can_transition_spec(STA_PHASE_ANALYZING, STA_PHASE_VERIFIED),
{
}

proof fn lemma_pack_unpack_roundtrip(epoch: u64, phase: u8)
    requires
        epoch <= MAX_STA_EPOCH,
        phase <= STA_PHASE_FAILED,
    ensures
        unpack_epoch_spec(pack_sta_state_spec(epoch, phase)) == epoch,
        unpack_phase_spec(pack_sta_state_spec(epoch, phase)) == phase,
{
    assert(((epoch << 8u64) | (phase as u64)) >> 8u64 == epoch) by (bit_vector)
        requires
            epoch <= 0x00ff_ffff_ffff_ffffu64,
            phase <= 6u8;
    assert((((epoch << 8u64) | (phase as u64)) & 0xffu64) as u8 == phase) by (bit_vector)
        requires
            epoch <= 0x00ff_ffff_ffff_ffffu64,
            phase <= 6u8;
}

proof fn lemma_derate_bounds_non_negative(base_ps: int, derate: int)
    requires
        base_ps >= 0,
        0 <= derate <= MAX_DERATE_PERMILLE as int,
    ensures
        (base_ps * derate) / 1000 >= 0,
{
    assert(base_ps * derate >= 0) by (nonlinear_arith)
        requires
            base_ps >= 0,
            0 <= derate <= 4000;
}

} // verus!

fn main() {}
