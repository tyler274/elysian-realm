// Standalone Verus specification for Wave 97 Track 97E (DAB-1698 / DAB-1213).
// Models M38 Purple-Team security invariants across 97A (libpipewire-abi),
// 97B (elysian-pw-pulse + elysian-pw-alsa), and 97C (libjack-abi + pw-cli).

#[allow(unused_imports)]
use vstd::prelude::*;

verus! {

pub spec const M38_ABI_FAULT_BIT: u64 = 2;
pub spec const M38_ABI_MAX_HANDLES: u64 = 1024;
pub spec const M38_ABI_PROP_MAX_ENTRIES: u64 = 128;
pub spec const M38_ABI_PROP_MAX_BYTES: u64 = 4096;
pub spec const M38_JACK_MAX_CLIENTS: u64 = 64;
pub spec const M38_UNSAFE_M38_BLOCKS_MAX: u64 = 1;
pub spec const M38_UNSAFE_M38_LINES_MAX: u64 = 1;
pub spec const M38_UNSAFE_BLOCKS_BASELINE: u64 = 497;
pub spec const M38_UNSAFE_LINES_BASELINE: u64 = 4176;
pub spec const M38_PA_MAX_FRAME_BYTES: u64 = 16777216;
pub spec const M38_PA_MAX_TAGSTRUCT_BYTES: u64 = 4096;
pub spec const M38_PA_MAX_NAME_BYTES: u64 = 4096;
pub spec const M38_PA_MAX_STREAMS: u64 = 128;
pub spec const M38_PA_MAX_SINKS: u64 = 32;
pub spec const M38_PA_MAX_SOURCES: u64 = 32;
pub spec const M38_PA_MAX_VOLUME: u64 = 65536;
pub spec const M38_ALSA_MAX_FRAMES_PER_CALL: u64 = 48000;
pub spec const M38_ALSA_MAX_CTL_ELEMS: u64 = 64;
pub spec const M38_CLI_MAX_ARG_LEN: u64 = 128;
pub spec const M38_CLI_MAX_ARGS: u64 = 16;
pub spec const M38_CLI_MAX_SNAPSHOT_NODES: u64 = 64;
pub spec const M38_SCM_RIGHTS_MAX_FDS: u64 = 16;
pub spec const M38_FAULT_BIT: u64 = 1;
pub spec const M38_EPOCH_SHIFT: u64 = 1;
pub spec const M38_MAX_EPOCH: u64 = 9223372036854775807;

pub open spec fn m38_ratchet_ok(
    m38_blk: u64,
    m38_ln: u64,
    repo_blk: u64,
    repo_ln: u64,
    repo_nosaf: u64,
) -> bool {
    m38_blk <= M38_UNSAFE_M38_BLOCKS_MAX
        && m38_ln <= M38_UNSAFE_M38_LINES_MAX
        && repo_blk <= M38_UNSAFE_BLOCKS_BASELINE
        && repo_ln <= M38_UNSAFE_LINES_BASELINE
        && repo_nosaf <= 209
}

pub open spec fn m38_fd_conserved(received: u64, consumed: u64, closed: u64) -> bool {
    received <= M38_SCM_RIGHTS_MAX_FDS && consumed + closed == received
}

pub open spec fn m38_prop_ptr_valid(issued_gen: u64, cur_gen: u64, freed: bool) -> bool {
    !freed && issued_gen == cur_gen
}

pub open spec fn m38_fault_gate_open(word: u64) -> bool {
    (word & M38_ABI_FAULT_BIT) == 0
}

pub open spec fn m38_widened_ptr_next(ptr: u32, frames: u32, ring: u32) -> int {
    ((ptr as int) + (frames as int)) % (ring as int)
}

pub proof fn lemma_m38_ratchet_blocks_regression(
    m38_blk: u64,
    m38_ln: u64,
    repo_blk: u64,
    repo_ln: u64,
    repo_nosaf: u64,
)
    requires
        m38_ratchet_ok(m38_blk, m38_ln, repo_blk, repo_ln, repo_nosaf),
    ensures
        m38_blk <= 1,
        m38_ln <= 1,
        repo_blk <= 497,
        repo_ln <= 4176,
        repo_nosaf <= 209,
{
}

pub proof fn lemma_m38_scm_rights_no_leak(received: u64, consumed: u64, closed: u64)
    requires
        m38_fd_conserved(received, consumed, closed),
    ensures
        received <= 16,
        consumed <= received,
        closed <= received,
        consumed + closed == received,
{
}

pub proof fn lemma_m38_prop_free_invalidates(issued_gen: u64, cur_gen: u64)
    ensures
        !m38_prop_ptr_valid(issued_gen, cur_gen, true),
        issued_gen != cur_gen ==> !m38_prop_ptr_valid(issued_gen, cur_gen, false),
{
}

pub proof fn lemma_m38_fault_gate_absorbs(word: u64)
    ensures
        !m38_fault_gate_open(word | M38_ABI_FAULT_BIT),
{
    assert((((word | 2u64) & 2u64) != 0u64)) by (bit_vector);
}

pub proof fn lemma_m38_latch_fault_absorbing(raw: u64)
    ensures
        ((raw | M38_FAULT_BIT) & M38_FAULT_BIT) != 0,
        (raw | M38_FAULT_BIT) >> M38_EPOCH_SHIFT == raw >> M38_EPOCH_SHIFT,
{
    assert(((raw | 1u64) & 1u64) == 1u64) by (bit_vector);
    assert((raw | 1u64) >> 1u64 == raw >> 1u64) by (bit_vector);
}

pub proof fn lemma_m38_widened_ptr_in_bounds(ptr: u32, frames: u32, ring: u32)
    requires
        ring > 0,
        ptr < ring,
        frames <= M38_ALSA_MAX_FRAMES_PER_CALL,
        frames <= ring,
    ensures
        m38_widened_ptr_next(ptr, frames, ring) >= 0,
        m38_widened_ptr_next(ptr, frames, ring) < ring as int,
{
}

pub proof fn lemma_m38_bounds_consistent()
    ensures
        M38_ABI_MAX_HANDLES == 1024,
        M38_ABI_PROP_MAX_ENTRIES == 128,
        M38_ABI_PROP_MAX_BYTES == 4096,
        M38_JACK_MAX_CLIENTS == 64,
        M38_PA_MAX_FRAME_BYTES == 16777216,
        M38_PA_MAX_TAGSTRUCT_BYTES == 4096,
        M38_PA_MAX_NAME_BYTES == 4096,
        M38_PA_MAX_STREAMS == 128,
        M38_PA_MAX_SINKS == 32,
        M38_PA_MAX_SOURCES == 32,
        M38_PA_MAX_VOLUME == 65536,
        M38_ALSA_MAX_CTL_ELEMS == 64,
        M38_CLI_MAX_ARG_LEN == 128,
        M38_CLI_MAX_ARGS == 16,
        M38_CLI_MAX_SNAPSHOT_NODES == 64,
        M38_MAX_EPOCH == 9223372036854775807,
{
}

} // verus!

fn main() {}
