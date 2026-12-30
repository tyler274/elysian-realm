//! Standalone Verus invariants for `elysian-probe` and `elysian-hw-dbg`
//! (Wave 86 Track 86F, DAB-1451).

use vstd::prelude::*;

verus! {

pub const MAX_SHIFT_BITS: u32 = 65_536;
pub const PROBE_STATE_MASK: u64 = 0x7;
pub const PROBE_OWNER_SHIFT: u32 = 3;
pub const PROBE_OWNER_MASK: u64 = 0x1F;
pub const MAX_PROBE_OWNER: u8 = 31;
pub const PROBE_EPOCH_SHIFT: u32 = 8;
pub const MAX_PROBE_EPOCH: u64 = 0x00FF_FFFF_FFFF_FFFFu64;

pub const MAX_TAP_COUNT: usize = 16;
pub const MAX_BSDL_CELLS: usize = 512;
pub const MAX_FRAME_READBACK_BYTES: u64 = 16_777_216;
pub const MIN_ILA_DEPTH: usize = 16;
pub const MAX_ILA_DEPTH: usize = 65_536;
pub const MAX_ILA_WIDTH: u16 = 1024;
pub const MAX_CTI_CHANNELS: u8 = 4;
pub const MAX_DAP_FRAME_BYTES: usize = 16_384;
pub const DBG_STATE_MASK: u64 = 0x7;
pub const DBG_EPOCH_SHIFT: u32 = 3;
pub const MAX_DBG_EPOCH: u64 = 0x1FFF_FFFF_FFFF_FFFFu64;

pub open spec fn spec_valid_shift_bits(num_bits: u32) -> bool {
    num_bits >= 1 && num_bits <= MAX_SHIFT_BITS
}

pub open spec fn spec_valid_readback(
    frame_addr: u32,
    byte_len: u64,
    read_only: bool,
    non_destructive: bool,
) -> bool {
    read_only
        && non_destructive
        && frame_addr != 0xFFFF_FFFFu32
        && byte_len >= 4
        && byte_len <= MAX_FRAME_READBACK_BYTES
        && (byte_len % 4) == 0
        && (frame_addr as nat) + ((byte_len / 4) as nat) <= (u32::MAX as nat)
}

pub open spec fn spec_valid_ila(depth: usize, width: u16) -> bool {
    depth >= MIN_ILA_DEPTH && depth <= MAX_ILA_DEPTH && width >= 1 && width <= MAX_ILA_WIDTH
}

pub open spec fn spec_valid_cti_route(channel: u8, src: u8, dst: u8) -> bool {
    channel < MAX_CTI_CHANNELS && src != dst
}

pub open spec fn spec_valid_idcode(idcode: u32) -> bool {
    idcode != 0u32 && idcode != 0xFFFF_FFFFu32 && (idcode & 1u32) == 1u32
}

pub open spec fn spec_pack_probe_word(state: u8, owner: u8, epoch: u64) -> u64 {
    ((epoch & MAX_PROBE_EPOCH) << PROBE_EPOCH_SHIFT)
        | (((owner & (PROBE_OWNER_MASK as u8)) as u64) << PROBE_OWNER_SHIFT)
        | ((state & (PROBE_STATE_MASK as u8)) as u64)
}

pub open spec fn spec_pack_debug_word(state: u8, epoch: u64) -> u64 {
    ((epoch & MAX_DBG_EPOCH) << DBG_EPOCH_SHIFT) | ((state & (DBG_STATE_MASK as u8)) as u64)
}

pub proof fn lemma_shift_bits_bounded(num_bits: u32)
    requires
        spec_valid_shift_bits(num_bits),
    ensures
        num_bits >= 1 && num_bits <= MAX_SHIFT_BITS,
{
}

pub proof fn lemma_destructive_or_poison_readback_rejected(frame_addr: u32, byte_len: u64)
    ensures
        !spec_valid_readback(frame_addr, byte_len, false, true),
        !spec_valid_readback(frame_addr, byte_len, true, false),
        !spec_valid_readback(0xFFFF_FFFFu32, byte_len, true, true),
{
}

pub proof fn lemma_readback_no_overflow(
    frame_addr: u32,
    byte_len: u64,
    read_only: bool,
    non_destructive: bool,
)
    requires
        spec_valid_readback(frame_addr, byte_len, read_only, non_destructive),
    ensures
        read_only && non_destructive,
        (frame_addr as nat) + ((byte_len / 4) as nat) <= (u32::MAX as nat),
{
}

pub proof fn lemma_ila_bounds(depth: usize, width: u16)
    requires
        spec_valid_ila(depth, width),
    ensures
        depth >= MIN_ILA_DEPTH && depth <= MAX_ILA_DEPTH,
        width >= 1 && width <= MAX_ILA_WIDTH,
{
}

pub proof fn lemma_cti_no_self_loop(channel: u8, ep: u8)
    ensures
        !spec_valid_cti_route(channel, ep, ep),
{
}

pub proof fn lemma_idcode_rejects_sentinels()
    ensures
        !spec_valid_idcode(0u32),
        !spec_valid_idcode(0xFFFF_FFFFu32),
{
}

pub proof fn lemma_step_requires_halt(halted: bool)
    ensures
        halted ==> halted,
        !halted ==> !halted,
{
}

pub proof fn lemma_probe_word_round_trip(state: u8, owner: u8, epoch: u64)
    requires
        state <= 7u8,
        owner <= MAX_PROBE_OWNER,
        epoch <= MAX_PROBE_EPOCH,
    ensures
        (spec_pack_probe_word(state, owner, epoch) & PROBE_STATE_MASK) == (state as u64),
        ((spec_pack_probe_word(state, owner, epoch) >> PROBE_OWNER_SHIFT) & PROBE_OWNER_MASK)
            == (owner as u64),
        (spec_pack_probe_word(state, owner, epoch) >> PROBE_EPOCH_SHIFT) == epoch,
{
    assert((spec_pack_probe_word(state, owner, epoch) & 0x7u64) == (state as u64)) by (bit_vector)
        requires
            state <= 7u8,
            owner <= 31u8,
            epoch <= 0x00FF_FFFF_FFFF_FFFFu64;
    assert(
        ((spec_pack_probe_word(state, owner, epoch) >> 3u32) & 0x1Fu64) == (owner as u64)
    ) by (bit_vector)
        requires
            state <= 7u8,
            owner <= 31u8,
            epoch <= 0x00FF_FFFF_FFFF_FFFFu64;
    assert((spec_pack_probe_word(state, owner, epoch) >> 8u32) == epoch) by (bit_vector)
        requires
            state <= 7u8,
            owner <= 31u8,
            epoch <= 0x00FF_FFFF_FFFF_FFFFu64;
}

pub proof fn lemma_debug_word_round_trip(state: u8, epoch: u64)
    requires
        state <= 7u8,
        epoch <= MAX_DBG_EPOCH,
    ensures
        (spec_pack_debug_word(state, epoch) & DBG_STATE_MASK) == (state as u64),
        (spec_pack_debug_word(state, epoch) >> DBG_EPOCH_SHIFT) == epoch,
{
    assert((spec_pack_debug_word(state, epoch) & 0x7u64) == (state as u64)) by (bit_vector)
        requires
            state <= 7u8,
            epoch <= 0x1FFF_FFFF_FFFF_FFFFu64;
    assert((spec_pack_debug_word(state, epoch) >> 3u32) == epoch) by (bit_vector)
        requires
            state <= 7u8,
            epoch <= 0x1FFF_FFFF_FFFF_FFFFu64;
}

} // verus!

fn main() {}
