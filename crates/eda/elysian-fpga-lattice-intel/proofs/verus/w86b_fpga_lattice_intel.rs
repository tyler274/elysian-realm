use vstd::prelude::*;

verus! {

pub const MAX_BLOCK_TYPE: u8 = 2;
pub const LATTICE_FAR_RESERVED_MASK: u32 = 0xFF00_0000;
pub const INTEL_FAR_RESERVED_MASK: u32 = 0xFC00_0000;
pub const LATTICE_SYNC_WORD: u32 = 0xBDB3_FF00;
pub const INTEL_SYNC_WORD: u32 = 0x6A6A_6A6A;
pub const PKT_HDR_RESERVED_MASK: u32 = 0x00FF_0000;

pub const PKT_NOP: u8 = 0;
pub const PKT_RESET_CRC: u8 = 1;
pub const PKT_IDCODE: u8 = 2;
pub const PKT_FRAME_ADDR: u8 = 3;
pub const PKT_FRAME_DATA: u8 = 4;
pub const PKT_FRAME_ECC: u8 = 5;
pub const PKT_CRC: u8 = 6;
pub const PKT_END: u8 = 7;

pub const PKT_DECISION_OK: u8 = 0;
pub const PKT_DECISION_ERR_TRUNCATED: u8 = 1;
pub const PKT_DECISION_ERR_CRC: u8 = 2;
pub const PKT_DECISION_ERR_FRAME: u8 = 3;

pub const BACKEND_FAULT_BIT: u64 = 0x8000_0000_0000_0000;
pub const BACKEND_COUNT_MASK: u64 = 0xFFFF_FFFF;
pub const IDCODE_MASK_STEPPING: u32 = 0x0FFF_FFFF;
pub const CONFIG_BASE_FRAME_ADDR: u32 = 0x0040_0000;

pub open spec fn spec_pack_verify_latch(faulted: bool, count: u32) -> u64 {
    (if faulted { BACKEND_FAULT_BIT } else { 0u64 }) | (count as u64)
}

pub open spec fn spec_check_packet_transition(
    saw_idcode: bool,
    frame_count: u32,
    crc_ok: bool,
    saw_end: bool,
    tag: u8,
    payload_words: u16,
    expected_frame_words: u16,
) -> u8 {
    if saw_end {
        PKT_DECISION_ERR_FRAME
    } else if tag > PKT_END {
        PKT_DECISION_ERR_FRAME
    } else {
        let expected_len: u16 = if tag == PKT_NOP || tag == PKT_RESET_CRC || tag == PKT_END {
            0u16
        } else if tag == PKT_FRAME_DATA {
            expected_frame_words
        } else {
            1u16
        };
        if payload_words != expected_len {
            PKT_DECISION_ERR_TRUNCATED
        } else if crc_ok && tag != PKT_NOP && tag != PKT_END {
            PKT_DECISION_ERR_CRC
        } else if tag == PKT_RESET_CRC && (saw_idcode || frame_count > 0u32 || crc_ok) {
            PKT_DECISION_ERR_CRC
        } else if tag == PKT_IDCODE && saw_idcode {
            PKT_DECISION_ERR_FRAME
        } else {
            PKT_DECISION_OK
        }
    }
}

pub proof fn lemma_midstream_reset_crc_rejected(
    saw_idcode: bool,
    frame_count: u32,
    crc_ok: bool,
    saw_end: bool,
    payload_words: u16,
    expected_frame_words: u16,
)
    requires
        saw_idcode || frame_count > 0u32 || crc_ok,
    ensures
        spec_check_packet_transition(
            saw_idcode,
            frame_count,
            crc_ok,
            saw_end,
            PKT_RESET_CRC,
            payload_words,
            expected_frame_words,
        ) != PKT_DECISION_OK,
{
}

pub proof fn lemma_post_crc_injection_rejected(
    saw_idcode: bool,
    frame_count: u32,
    saw_end: bool,
    tag: u8,
    payload_words: u16,
    expected_frame_words: u16,
)
    requires
        tag != PKT_NOP,
        tag != PKT_END,
    ensures
        spec_check_packet_transition(
            saw_idcode,
            frame_count,
            true,
            saw_end,
            tag,
            payload_words,
            expected_frame_words,
        ) != PKT_DECISION_OK,
{
}

pub proof fn lemma_post_end_always_rejected(
    saw_idcode: bool,
    frame_count: u32,
    crc_ok: bool,
    tag: u8,
    payload_words: u16,
    expected_frame_words: u16,
)
    ensures
        spec_check_packet_transition(
            saw_idcode,
            frame_count,
            crc_ok,
            true,
            tag,
            payload_words,
            expected_frame_words,
        ) == PKT_DECISION_ERR_FRAME,
{
}

pub proof fn lemma_malformed_length_rejected(
    saw_idcode: bool,
    frame_count: u32,
    crc_ok: bool,
    tag: u8,
    payload_words: u16,
    expected_frame_words: u16,
)
    requires
        tag <= PKT_END,
        (tag == PKT_NOP || tag == PKT_RESET_CRC || tag == PKT_END) ==> payload_words != 0u16,
        (tag == PKT_IDCODE || tag == PKT_FRAME_ADDR || tag == PKT_FRAME_ECC || tag == PKT_CRC) ==> payload_words != 1u16,
        (tag == PKT_FRAME_DATA) ==> payload_words != expected_frame_words,
    ensures
        spec_check_packet_transition(
            saw_idcode,
            frame_count,
            crc_ok,
            false,
            tag,
            payload_words,
            expected_frame_words,
        ) == PKT_DECISION_ERR_TRUNCATED,
{
}

pub proof fn lemma_lattice_far_roundtrip(block: u32, tb: u32, row: u32, col: u32, minor: u32)
    requires
        block <= 2u32,
        tb <= 1u32,
        row <= 0x1Fu32,
        col <= 0xFFu32,
        minor <= 0xFFu32,
    ensures
        (((block << 22u32) | (tb << 21u32) | (row << 16u32) | (col << 8u32) | minor) & LATTICE_FAR_RESERVED_MASK) == 0u32,
        ((((block << 22u32) | (tb << 21u32) | (row << 16u32) | (col << 8u32) | minor) >> 22u32) & 0x3u32) == block,
        ((((block << 22u32) | (tb << 21u32) | (row << 16u32) | (col << 8u32) | minor) >> 21u32) & 1u32) == tb,
        ((((block << 22u32) | (tb << 21u32) | (row << 16u32) | (col << 8u32) | minor) >> 16u32) & 0x1Fu32) == row,
        ((((block << 22u32) | (tb << 21u32) | (row << 16u32) | (col << 8u32) | minor) >> 8u32) & 0xFFu32) == col,
        (((block << 22u32) | (tb << 21u32) | (row << 16u32) | (col << 8u32) | minor) & 0xFFu32) == minor,
{
    assert((((block << 22u32) | (tb << 21u32) | (row << 16u32) | (col << 8u32) | minor) & 0xFF00_0000u32) == 0u32) by (bit_vector)
        requires block <= 2u32, tb <= 1u32, row <= 0x1Fu32, col <= 0xFFu32, minor <= 0xFFu32;
    assert(((((block << 22u32) | (tb << 21u32) | (row << 16u32) | (col << 8u32) | minor) >> 22u32) & 0x3u32) == block) by (bit_vector)
        requires block <= 2u32, tb <= 1u32, row <= 0x1Fu32, col <= 0xFFu32, minor <= 0xFFu32;
    assert(((((block << 22u32) | (tb << 21u32) | (row << 16u32) | (col << 8u32) | minor) >> 21u32) & 1u32) == tb) by (bit_vector)
        requires block <= 2u32, tb <= 1u32, row <= 0x1Fu32, col <= 0xFFu32, minor <= 0xFFu32;
    assert(((((block << 22u32) | (tb << 21u32) | (row << 16u32) | (col << 8u32) | minor) >> 16u32) & 0x1Fu32) == row) by (bit_vector)
        requires block <= 2u32, tb <= 1u32, row <= 0x1Fu32, col <= 0xFFu32, minor <= 0xFFu32;
    assert(((((block << 22u32) | (tb << 21u32) | (row << 16u32) | (col << 8u32) | minor) >> 8u32) & 0xFFu32) == col) by (bit_vector)
        requires block <= 2u32, tb <= 1u32, row <= 0x1Fu32, col <= 0xFFu32, minor <= 0xFFu32;
    assert((((block << 22u32) | (tb << 21u32) | (row << 16u32) | (col << 8u32) | minor) & 0xFFu32) == minor) by (bit_vector)
        requires block <= 2u32, tb <= 1u32, row <= 0x1Fu32, col <= 0xFFu32, minor <= 0xFFu32;
}

pub proof fn lemma_intel_far_roundtrip(block: u32, tb: u32, row: u32, col: u32, minor: u32)
    requires
        block <= 2u32,
        tb <= 1u32,
        row <= 0x3Fu32,
        col <= 0x1FFu32,
        minor <= 0x3Fu32,
    ensures
        (((block << 22u32) | (tb << 21u32) | (row << 15u32) | (col << 6u32) | minor) & INTEL_FAR_RESERVED_MASK) == 0u32,
        ((((block << 22u32) | (tb << 21u32) | (row << 15u32) | (col << 6u32) | minor) >> 22u32) & 0xFu32) == block,
        ((((block << 22u32) | (tb << 21u32) | (row << 15u32) | (col << 6u32) | minor) >> 21u32) & 1u32) == tb,
        ((((block << 22u32) | (tb << 21u32) | (row << 15u32) | (col << 6u32) | minor) >> 15u32) & 0x3Fu32) == row,
        ((((block << 22u32) | (tb << 21u32) | (row << 15u32) | (col << 6u32) | minor) >> 6u32) & 0x1FFu32) == col,
        (((block << 22u32) | (tb << 21u32) | (row << 15u32) | (col << 6u32) | minor) & 0x3Fu32) == minor,
{
    assert((((block << 22u32) | (tb << 21u32) | (row << 15u32) | (col << 6u32) | minor) & 0xFC00_0000u32) == 0u32) by (bit_vector)
        requires block <= 2u32, tb <= 1u32, row <= 0x3Fu32, col <= 0x1FFu32, minor <= 0x3Fu32;
    assert(((((block << 22u32) | (tb << 21u32) | (row << 15u32) | (col << 6u32) | minor) >> 22u32) & 0xFu32) == block) by (bit_vector)
        requires block <= 2u32, tb <= 1u32, row <= 0x3Fu32, col <= 0x1FFu32, minor <= 0x3Fu32;
    assert(((((block << 22u32) | (tb << 21u32) | (row << 15u32) | (col << 6u32) | minor) >> 21u32) & 1u32) == tb) by (bit_vector)
        requires block <= 2u32, tb <= 1u32, row <= 0x3Fu32, col <= 0x1FFu32, minor <= 0x3Fu32;
    assert(((((block << 22u32) | (tb << 21u32) | (row << 15u32) | (col << 6u32) | minor) >> 15u32) & 0x3Fu32) == row) by (bit_vector)
        requires block <= 2u32, tb <= 1u32, row <= 0x3Fu32, col <= 0x1FFu32, minor <= 0x3Fu32;
    assert(((((block << 22u32) | (tb << 21u32) | (row << 15u32) | (col << 6u32) | minor) >> 6u32) & 0x1FFu32) == col) by (bit_vector)
        requires block <= 2u32, tb <= 1u32, row <= 0x3Fu32, col <= 0x1FFu32, minor <= 0x3Fu32;
    assert((((block << 22u32) | (tb << 21u32) | (row << 15u32) | (col << 6u32) | minor) & 0x3Fu32) == minor) by (bit_vector)
        requires block <= 2u32, tb <= 1u32, row <= 0x3Fu32, col <= 0x1FFu32, minor <= 0x3Fu32;
}

pub proof fn lemma_verify_latch_roundtrip_and_absorbing(faulted: bool, count: u32)
    ensures
        ((spec_pack_verify_latch(faulted, count) & BACKEND_FAULT_BIT) != 0u64) == faulted,
        (spec_pack_verify_latch(faulted, count) & BACKEND_COUNT_MASK) == (count as u64),
        faulted ==> (((spec_pack_verify_latch(true, count) | BACKEND_FAULT_BIT) & BACKEND_FAULT_BIT) != 0u64),
{
    let flag: u64 = if faulted { BACKEND_FAULT_BIT } else { 0u64 };
    assert((((flag | (count as u64)) & 0x8000_0000_0000_0000u64) != 0u64) == (flag != 0u64)) by (bit_vector)
        requires flag == 0u64 || flag == 0x8000_0000_0000_0000u64, (count as u64) <= 0xFFFF_FFFFu64;
    assert(((flag | (count as u64)) & 0xFFFF_FFFFu64) == (count as u64)) by (bit_vector)
        requires flag == 0u64 || flag == 0x8000_0000_0000_0000u64, (count as u64) <= 0xFFFF_FFFFu64;
    assert((((0x8000_0000_0000_0000u64 | (count as u64)) | 0x8000_0000_0000_0000u64) & 0x8000_0000_0000_0000u64) != 0u64) by (bit_vector);
}

} // verus!

fn main() {}
