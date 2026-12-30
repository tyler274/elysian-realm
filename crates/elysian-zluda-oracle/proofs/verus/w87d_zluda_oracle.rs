//! Standalone Verus invariants for `elysian-zluda-oracle`
//! (Wave 87 Track 87D, DAB-1560).

use vstd::prelude::*;

verus! {

pub const MAX_TRACE_EVENTS: usize = 10_000;
pub const MAX_SYMBOL_LEN: usize = 128;
pub const CUDA_POISON_HANDLE: u64 = 0xFFFF_FFFF_FFFF_FFFFu64;
pub const MAX_ICD_NAME_LEN: usize = 64;
pub const ORACLE_STATE_MASK: u64 = 0x7;
pub const ORACLE_EPOCH_SHIFT: u32 = 3;
pub const MAX_ORACLE_EPOCH: u64 = 0x1FFF_FFFF_FFFF_FFFFu64;

pub open spec fn spec_ratchet_ok(
    base_passed: u32,
    base_ignored: u32,
    base_is_passed: bool,
    cur_passed: u32,
    cur_failed: u32,
    cur_ignored: u32,
    cur_is_passed: bool,
) -> bool {
    cur_failed == 0
        && (!base_is_passed || cur_is_passed)
        && cur_passed >= base_passed
        && cur_ignored <= base_ignored
}

pub open spec fn spec_trace_event_valid(
    seq: u32,
    idx: usize,
    handle_digest: u64,
    sym_len: usize,
) -> bool {
    (seq as usize) == idx
        && idx < MAX_TRACE_EVENTS
        && sym_len >= 1
        && sym_len <= MAX_SYMBOL_LEN
        && handle_digest != CUDA_POISON_HANDLE
}

pub open spec fn spec_pack_oracle_word(state: u8, epoch: u64) -> u64 {
    ((epoch & MAX_ORACLE_EPOCH) << ORACLE_EPOCH_SHIFT) | ((state & (ORACLE_STATE_MASK as u8)) as u64)
}

pub proof fn lemma_ratchet_rejects_failures(
    base_passed: u32,
    base_ignored: u32,
    base_is_passed: bool,
    cur_passed: u32,
    cur_failed: u32,
    cur_ignored: u32,
    cur_is_passed: bool,
)
    requires
        cur_failed > 0,
    ensures
        !spec_ratchet_ok(
            base_passed,
            base_ignored,
            base_is_passed,
            cur_passed,
            cur_failed,
            cur_ignored,
            cur_is_passed,
        ),
{
}

pub proof fn lemma_ratchet_rejects_passed_drop(
    base_passed: u32,
    base_ignored: u32,
    cur_passed: u32,
    cur_ignored: u32,
)
    requires
        cur_passed < base_passed,
    ensures
        !spec_ratchet_ok(
            base_passed,
            base_ignored,
            true,
            cur_passed,
            0u32,
            cur_ignored,
            true,
        ),
{
}

pub proof fn lemma_ratchet_rejects_status_downgrade(
    base_passed: u32,
    base_ignored: u32,
    cur_passed: u32,
    cur_ignored: u32,
)
    ensures
        !spec_ratchet_ok(
            base_passed,
            base_ignored,
            true,
            cur_passed,
            0u32,
            cur_ignored,
            false,
        ),
{
}

pub proof fn lemma_poison_handle_rejected(seq: u32, idx: usize, sym_len: usize)
    ensures
        !spec_trace_event_valid(seq, idx, CUDA_POISON_HANDLE, sym_len),
{
}

pub proof fn lemma_trace_event_bounded(seq: u32, idx: usize, handle_digest: u64, sym_len: usize)
    requires
        spec_trace_event_valid(seq, idx, handle_digest, sym_len),
    ensures
        idx < MAX_TRACE_EVENTS,
        sym_len >= 1 && sym_len <= MAX_SYMBOL_LEN,
        handle_digest != CUDA_POISON_HANDLE,
{
}

pub proof fn lemma_oracle_word_round_trip(state: u8, epoch: u64)
    requires
        state <= 7u8,
        epoch <= MAX_ORACLE_EPOCH,
    ensures
        (spec_pack_oracle_word(state, epoch) & ORACLE_STATE_MASK) == (state as u64),
        (spec_pack_oracle_word(state, epoch) >> ORACLE_EPOCH_SHIFT) == epoch,
{
    assert((spec_pack_oracle_word(state, epoch) & 0x7u64) == (state as u64)) by (bit_vector)
        requires
            state <= 7u8,
            epoch <= 0x1FFF_FFFF_FFFF_FFFFu64;
    assert((spec_pack_oracle_word(state, epoch) >> 3u32) == epoch) by (bit_vector)
        requires
            state <= 7u8,
            epoch <= 0x1FFF_FFFF_FFFF_FFFFu64;
}

} // verus!

fn main() {}
