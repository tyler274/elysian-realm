// Standalone Verus formal proofs for Track 86D (DAB-1448, M27.4):
// elysian-zed-fpga, elysian-eda-lsp, and elysian-eda-view.

use vstd::prelude::*;

verus! {

pub const MAX_MANIFEST_CAPS: usize = 8;
pub const MAX_CONFIG_BYTES: usize = 65536;
pub const MAX_PATH_BYTES: usize = 256;
pub const MAX_PROJECT_FILES: usize = 4096;
pub const MAX_CACHE_ENTRIES: usize = 1024;
pub const MIN_CDC_SYNC_STAGES: u8 = 2;
pub const MAX_FORMAT_BYTES: usize = 65536;
pub const MAX_WAVEFORM_BYTES: usize = 16777216;
pub const FRAME_BUDGET_120FPS_NS: u64 = 8333333;
pub const MAX_RENDER_COMMANDS: usize = 4096;
pub const EXT_PHASE_SHIFT: u64 = 8;
pub const MAX_EXT_EPOCH: u64 = 0x00ff_ffff_ffff_ffffu64;
pub const EXT_PHASE_UNLOADED: u8 = 0;
pub const EXT_PHASE_SANDBOXED: u8 = 1;
pub const EXT_PHASE_ACTIVE: u8 = 2;
pub const EXT_PHASE_REVOKED: u8 = 3;
pub const EXT_PHASE_FAILED: u8 = 4;

pub open spec fn is_cap_allowed_spec(cap_id: u8) -> bool {
    cap_id <= 3u8
}

pub open spec fn is_cache_fresh_spec(entry_rev: u64, current_rev: u64) -> bool {
    entry_rev >= current_rev
}

pub open spec fn cdc_single_bit_safe_spec(sync_stages: u8) -> bool {
    sync_stages >= MIN_CDC_SYNC_STAGES
}

pub open spec fn cdc_multibit_safe_spec(has_handshake_or_gray: bool, sync_stages: u8) -> bool {
    has_handshake_or_gray && sync_stages >= MIN_CDC_SYNC_STAGES
}

pub open spec fn frame_within_120fps_spec(elapsed_ns: u64) -> bool {
    elapsed_ns <= FRAME_BUDGET_120FPS_NS
}

pub open spec fn latch_is_absorbing_spec(phase: u8) -> bool {
    phase == EXT_PHASE_REVOKED || phase == EXT_PHASE_FAILED
}

pub open spec fn latch_can_transition_spec(cur: u8, next: u8) -> bool {
    if latch_is_absorbing_spec(cur) {
        false
    } else {
        (cur == EXT_PHASE_UNLOADED && next == EXT_PHASE_SANDBOXED)
            || (cur == EXT_PHASE_SANDBOXED && next == EXT_PHASE_ACTIVE)
            || (cur <= EXT_PHASE_ACTIVE && (next == EXT_PHASE_REVOKED || next == EXT_PHASE_FAILED))
    }
}

pub open spec fn pack_state_spec(epoch: u64, phase: u8) -> u64 {
    (epoch << EXT_PHASE_SHIFT) | (phase as u64)
}

pub open spec fn unpack_epoch_spec(raw: u64) -> u64 {
    raw >> EXT_PHASE_SHIFT
}

pub open spec fn unpack_phase_spec(raw: u64) -> u8 {
    (raw & 0xffu64) as u8
}

proof fn lemma_forbidden_caps_denied(cap_id: u8)
    requires
        cap_id >= 4u8,
    ensures
        !is_cap_allowed_spec(cap_id),
{
}

proof fn lemma_stale_cache_rejected(entry_rev: u64, current_rev: u64)
    requires
        entry_rev < current_rev,
    ensures
        !is_cache_fresh_spec(entry_rev, current_rev),
{
}

proof fn lemma_cache_fresh_iff_ge(entry_rev: u64, current_rev: u64)
    ensures
        is_cache_fresh_spec(entry_rev, current_rev) <==> entry_rev >= current_rev,
{
}

proof fn lemma_cdc_single_bit_requires_two_stages(stages: u8)
    requires
        stages < MIN_CDC_SYNC_STAGES,
    ensures
        !cdc_single_bit_safe_spec(stages),
{
}

proof fn lemma_cdc_multibit_requires_handshake_and_stages(has_hs: bool, stages: u8)
    ensures
        (!has_hs || stages < MIN_CDC_SYNC_STAGES) ==> !cdc_multibit_safe_spec(has_hs, stages),
{
}

proof fn lemma_frame_budget_exact(elapsed_ns: u64)
    ensures
        frame_within_120fps_spec(elapsed_ns) <==> elapsed_ns <= FRAME_BUDGET_120FPS_NS,
{
}

proof fn lemma_render_cap_positive()
    ensures
        MAX_RENDER_COMMANDS > 0usize,
        MAX_WAVEFORM_BYTES > 0usize,
        MAX_PROJECT_FILES > 0usize,
{
}

proof fn lemma_absorbing_blocks_all_transitions(cur: u8, next: u8)
    requires
        latch_is_absorbing_spec(cur),
    ensures
        !latch_can_transition_spec(cur, next),
{
}

proof fn lemma_cannot_skip_sandbox_to_active()
    ensures
        !latch_can_transition_spec(EXT_PHASE_UNLOADED, EXT_PHASE_ACTIVE),
{
}

proof fn lemma_pack_unpack_roundtrip(epoch: u64, phase: u8)
    requires
        epoch <= MAX_EXT_EPOCH,
        phase <= EXT_PHASE_FAILED,
    ensures
        unpack_epoch_spec(pack_state_spec(epoch, phase)) == epoch,
        unpack_phase_spec(pack_state_spec(epoch, phase)) == phase,
{
    assert(((epoch << 8u64) | (phase as u64)) >> 8u64 == epoch) by (bit_vector)
        requires
            epoch <= 0x00ff_ffff_ffff_ffffu64,
            phase <= 4u8;
    assert((((epoch << 8u64) | (phase as u64)) & 0xffu64) as u8 == phase) by (bit_vector)
        requires
            epoch <= 0x00ff_ffff_ffff_ffffu64,
            phase <= 4u8;
}

proof fn lemma_caps_and_limits_consistent()
    ensures
        MAX_MANIFEST_CAPS <= 8usize,
        MAX_PATH_BYTES <= MAX_CONFIG_BYTES,
        MAX_CACHE_ENTRIES <= 1024usize,
        MAX_FORMAT_BYTES == MAX_CONFIG_BYTES,
{
}

} // verus!

fn main() {}
