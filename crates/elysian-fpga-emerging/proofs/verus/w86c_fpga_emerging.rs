// Standalone Verus specification and proof model for `elysian-fpga-emerging`
// (Wave 86 Track 86C, Refs DAB-1447). Zero solver escapes.

use vstd::prelude::*;

verus! {

pub spec const FAR_RESERVED_BIT: u32 = 0x8000_0000u32;
pub spec const FAR_MINOR_UNUSED: u32 = 0x0000_0300u32;
pub spec const FAR_MAX_BLOCK_TYPE: u8 = 7u8;
pub spec const FAR_MAX_ROW: u8 = 63u8;
pub spec const FAR_MAX_COL: u16 = 2047u16;

pub open spec fn encode_far(bt: u8, tb: bool, row: u8, col: u16, minor: u8) -> u32 {
    ((bt as u32) << 28u32)
        | (if tb { 1u32 << 27u32 } else { 0u32 })
        | ((row as u32) << 21u32)
        | ((col as u32) << 10u32)
        | (minor as u32)
}

pub open spec fn rcrc_allowed(saw_idcode: bool, frame_count: u32, saw_crc: bool) -> bool {
    !saw_idcode && frame_count == 0u32 && !saw_crc
}

pub open spec fn post_crc_packet_allowed(is_start_or_desync: bool, saw_crc: bool) -> bool {
    !saw_crc || is_start_or_desync
}

pub open spec fn pkt_len_valid(expected: usize, actual: usize) -> bool {
    expected == actual && actual > 0
}

pub open spec fn frame_write_allowed(in_range: bool, is_static_protected: bool) -> bool {
    in_range && !is_static_protected
}

pub proof fn lemma_far_has_no_reserved_bits(bt: u8, tb: bool, row: u8, col: u16, minor: u8)
    requires
        bt <= FAR_MAX_BLOCK_TYPE,
        row <= FAR_MAX_ROW,
        col <= FAR_MAX_COL,
    ensures
        (encode_far(bt, tb, row, col, minor) & FAR_RESERVED_BIT) == 0u32,
        (encode_far(bt, tb, row, col, minor) & FAR_MINOR_UNUSED) == 0u32,
{
    let raw = encode_far(bt, tb, row, col, minor);
    assert(
        (((bt as u32) << 28u32)
            | (if tb { 1u32 << 27u32 } else { 0u32 })
            | ((row as u32) << 21u32)
            | ((col as u32) << 10u32)
            | (minor as u32)) & 0x8000_0300u32 == 0u32
    ) by (bit_vector)
        requires
            bt as u32 <= 7u32,
            row as u32 <= 63u32,
            col as u32 <= 2047u32,
    ;
    assert((raw & 0x8000_0000u32) == 0u32) by (bit_vector)
        requires (raw & 0x8000_0300u32) == 0u32;
    assert((raw & 0x0000_0300u32) == 0u32) by (bit_vector)
        requires (raw & 0x8000_0300u32) == 0u32;
}

pub proof fn lemma_mid_stream_rcrc_rejected(saw_idcode: bool, frame_count: u32, saw_crc: bool)
    requires
        saw_idcode || frame_count > 0u32 || saw_crc,
    ensures
        !rcrc_allowed(saw_idcode, frame_count, saw_crc),
{
}

pub proof fn lemma_post_crc_injection_rejected()
    ensures
        !post_crc_packet_allowed(false, true),
        post_crc_packet_allowed(true, true),
{
}

pub proof fn lemma_pkt_len_mismatch_rejected(expected: usize, actual: usize)
    requires
        expected != actual,
    ensures
        !pkt_len_valid(expected, actual),
{
}

pub proof fn lemma_protected_frame_never_writable(in_range: bool)
    ensures
        !frame_write_allowed(in_range, true),
{
}

} // verus!

fn main() {}
