//! Verus formal invariants for Wave 61 Track 61G (`DAB-1059`, `DAB-1055`):
//! - Zero input injection in `Guide` mode regardless of capabilities or HITL.
//! - Absorbing `KillSwitch` monotonicity and preemption on `Execute` and TTS.
//! - Capability + HITL gating for high-stakes / `uinput` actions.
//! - Sub-100ms voice barge-in deadline and epoch monotonicity.
//! - Zero-network LiveUSB-to-desktop session handoff resetting to `Guide` mode.

use vstd::prelude::*;

verus! {

pub const MAX_WAVEFORM_LEVEL: u16 = 1000;
pub const MAX_GUIDE_ANNOTATIONS: usize = 16;
pub const MAX_BARGE_IN_MS: u32 = 100;

/// Returns `true` iff input injection is permitted for `mode`.
/// Mode `0` = `Guide`, mode `1` = `Execute`.
pub open spec fn spec_guide_allows_input(mode: u8) -> bool {
    mode == 1
}

/// Complete authorization predicate for an `Execute` action.
pub open spec fn spec_execute_permitted(
    mode: u8,
    killed: bool,
    epoch_matches: bool,
    high_stakes: bool,
    has_cap: bool,
    has_valid_hitl: bool,
) -> bool {
    spec_guide_allows_input(mode)
        && !killed
        && epoch_matches
        && has_cap
        && (!high_stakes || has_valid_hitl)
}

/// Proves `Guide` mode never permits input injection under any combination of
/// capabilities, HITL tokens, kill-switch state, or epoch.
pub proof fn lemma_guide_mode_zero_input(
    killed: bool,
    epoch_matches: bool,
    high_stakes: bool,
    has_cap: bool,
    has_valid_hitl: bool,
)
    ensures
        !spec_guide_allows_input(0),
        !spec_execute_permitted(0, killed, epoch_matches, high_stakes, has_cap, has_valid_hitl),
{
}

/// Monotonic absorbing transition for the kill-switch latch.
pub open spec fn spec_kill_next(prev_killed: bool, trip: bool) -> bool {
    prev_killed || trip
}

/// Proves once engaged, the kill switch remains engaged forever and blocks all
/// execute actions and TTS chunk admissions.
pub proof fn lemma_kill_switch_absorbing_and_blocks(
    prev_killed: bool,
    trip1: bool,
    trip2: bool,
    mode: u8,
    epoch_matches: bool,
    high_stakes: bool,
    has_cap: bool,
    has_valid_hitl: bool,
)
    ensures
        prev_killed ==> spec_kill_next(prev_killed, trip1),
        prev_killed ==> spec_kill_next(spec_kill_next(prev_killed, trip1), trip2),
        prev_killed ==> !spec_execute_permitted(
            mode,
            spec_kill_next(prev_killed, trip1),
            epoch_matches,
            high_stakes,
            has_cap,
            has_valid_hitl,
        ),
{
}

/// Proves high-stakes / `uinput` actions require both capability and HITL token.
pub proof fn lemma_high_stakes_requires_cap_and_hitl(
    mode: u8,
    killed: bool,
    epoch_matches: bool,
    has_cap: bool,
    has_valid_hitl: bool,
)
    ensures
        !has_cap ==> !spec_execute_permitted(mode, killed, epoch_matches, true, has_cap, has_valid_hitl),
        !has_valid_hitl ==> !spec_execute_permitted(mode, killed, epoch_matches, true, has_cap, has_valid_hitl),
        spec_execute_permitted(mode, killed, epoch_matches, true, has_cap, has_valid_hitl)
            ==> (mode == 1 && !killed && epoch_matches && has_cap && has_valid_hitl),
{
}

/// Predicate modeling sub-100ms voice barge-in admission.
pub open spec fn spec_barge_in_ok(latency_ms: u32) -> bool {
    latency_ms <= MAX_BARGE_IN_MS
}

/// Predicate modeling TTS chunk admission against kill-switch and stream epoch.
pub open spec fn spec_tts_admitted(killed: bool, chunk_epoch: nat, current_epoch: nat) -> bool {
    !killed && chunk_epoch == current_epoch
}

/// Proves barge-in rejects latency > 100ms and advancing the epoch rejects prior chunks.
pub proof fn lemma_barge_in_preempts_old_epoch(
    latency_ms: u32,
    old_epoch: nat,
    killed: bool,
)
    ensures
        latency_ms > MAX_BARGE_IN_MS ==> !spec_barge_in_ok(latency_ms),
        !spec_tts_admitted(killed, old_epoch, old_epoch + 1),
        killed ==> !spec_tts_admitted(killed, old_epoch + 1, old_epoch + 1),
{
}

/// Predicate validating a zero-network LiveUSB -> installed-desktop handoff.
pub open spec fn spec_handoff_valid(
    from_live: bool,
    network_required: bool,
    session_id: u64,
) -> bool {
    from_live && !network_required && session_id != 0
}

/// Result mode of any valid handoff is always `Guide` (`0`).
pub open spec fn spec_handoff_result_mode(_src_mode: u8) -> u8 {
    0
}

/// Proves handoff fails closed on non-LiveUSB, network-requiring, or zero-id inputs
/// and always resets the resulting mode to `Guide` (`0`).
pub proof fn lemma_handoff_safe_and_offline(
    from_live: bool,
    network_required: bool,
    session_id: u64,
    src_mode: u8,
)
    ensures
        !from_live ==> !spec_handoff_valid(from_live, network_required, session_id),
        network_required ==> !spec_handoff_valid(from_live, network_required, session_id),
        session_id == 0 ==> !spec_handoff_valid(from_live, network_required, session_id),
        spec_handoff_result_mode(src_mode) == 0,
        !spec_guide_allows_input(spec_handoff_result_mode(src_mode)),
{
}

} // verus!

fn main() {}
