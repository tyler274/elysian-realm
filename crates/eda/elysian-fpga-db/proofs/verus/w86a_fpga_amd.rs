use vstd::prelude::*;

verus! {

pub const DB_FAULT_BIT: u64 = 0x8000_0000_0000_0000;
pub const MAX_WORDS_PER_FRAME: u16 = 256;
pub const MAX_DEVICE_TILES: usize = 4096;
pub const AMD_IDCODE_MASK: u32 = 0x0FFF_FFFF;
pub const WORDS_PER_FRAME_7SERIES: u16 = 101;
pub const WORDS_PER_FRAME_USPLUS: u16 = 93;
pub const WORDS_PER_FRAME_VERSAL: u16 = 101;

pub open spec fn spec_pack_db_latch(faulted: bool, commits: u32) -> u64 {
    (if faulted { DB_FAULT_BIT } else { 0u64 }) | (commits as u64)
}

pub open spec fn spec_is_frame_allowed(addr: u32, start: u32, count: u32, protected: bool) -> bool {
    !protected && count > 0u32 && (start as int) + (count as int) <= (u32::MAX as int) && addr >= start && (addr as int) < (start as int) + (count as int)
}

pub proof fn lemma_7series_far_roundtrip(block: u32, tb: u32, row: u32, col: u32, minor: u32)
    requires
        block <= 0x7u32,
        tb <= 1u32,
        row <= 0x1Fu32,
        col <= 0x3FFu32,
        minor <= 0x7Fu32,
    ensures
        (((block << 23u32) | (tb << 22u32) | (row << 17u32) | (col << 7u32) | minor) >> 23u32) == block,
        ((((block << 23u32) | (tb << 22u32) | (row << 17u32) | (col << 7u32) | minor) >> 22u32) & 1u32) == tb,
        ((((block << 23u32) | (tb << 22u32) | (row << 17u32) | (col << 7u32) | minor) >> 17u32) & 0x1Fu32) == row,
        ((((block << 23u32) | (tb << 22u32) | (row << 17u32) | (col << 7u32) | minor) >> 7u32) & 0x3FFu32) == col,
        (((block << 23u32) | (tb << 22u32) | (row << 17u32) | (col << 7u32) | minor) & 0x7Fu32) == minor,
{
    assert((((block << 23u32) | (tb << 22u32) | (row << 17u32) | (col << 7u32) | minor) >> 23u32) == block) by (bit_vector)
        requires block <= 0x7u32, tb <= 1u32, row <= 0x1Fu32, col <= 0x3FFu32, minor <= 0x7Fu32;
    assert(((((block << 23u32) | (tb << 22u32) | (row << 17u32) | (col << 7u32) | minor) >> 22u32) & 1u32) == tb) by (bit_vector)
        requires block <= 0x7u32, tb <= 1u32, row <= 0x1Fu32, col <= 0x3FFu32, minor <= 0x7Fu32;
    assert(((((block << 23u32) | (tb << 22u32) | (row << 17u32) | (col << 7u32) | minor) >> 17u32) & 0x1Fu32) == row) by (bit_vector)
        requires block <= 0x7u32, tb <= 1u32, row <= 0x1Fu32, col <= 0x3FFu32, minor <= 0x7Fu32;
    assert(((((block << 23u32) | (tb << 22u32) | (row << 17u32) | (col << 7u32) | minor) >> 7u32) & 0x3FFu32) == col) by (bit_vector)
        requires block <= 0x7u32, tb <= 1u32, row <= 0x1Fu32, col <= 0x3FFu32, minor <= 0x7Fu32;
    assert((((block << 23u32) | (tb << 22u32) | (row << 17u32) | (col << 7u32) | minor) & 0x7Fu32) == minor) by (bit_vector)
        requires block <= 0x7u32, tb <= 1u32, row <= 0x1Fu32, col <= 0x3FFu32, minor <= 0x7Fu32;
}

pub proof fn lemma_usplus_far_roundtrip(block: u32, row: u32, col: u32, minor: u32)
    requires
        block <= 0x7u32,
        row <= 0x1Fu32,
        col <= 0x3FFu32,
        minor <= 0xFFu32,
    ensures
        (((block << 23u32) | (row << 18u32) | (col << 8u32) | minor) >> 23u32) == block,
        ((((block << 23u32) | (row << 18u32) | (col << 8u32) | minor) >> 18u32) & 0x1Fu32) == row,
        ((((block << 23u32) | (row << 18u32) | (col << 8u32) | minor) >> 8u32) & 0x3FFu32) == col,
        (((block << 23u32) | (row << 18u32) | (col << 8u32) | minor) & 0xFFu32) == minor,
{
    assert((((block << 23u32) | (row << 18u32) | (col << 8u32) | minor) >> 23u32) == block) by (bit_vector)
        requires block <= 0x7u32, row <= 0x1Fu32, col <= 0x3FFu32, minor <= 0xFFu32;
    assert(((((block << 23u32) | (row << 18u32) | (col << 8u32) | minor) >> 18u32) & 0x1Fu32) == row) by (bit_vector)
        requires block <= 0x7u32, row <= 0x1Fu32, col <= 0x3FFu32, minor <= 0xFFu32;
    assert(((((block << 23u32) | (row << 18u32) | (col << 8u32) | minor) >> 8u32) & 0x3FFu32) == col) by (bit_vector)
        requires block <= 0x7u32, row <= 0x1Fu32, col <= 0x3FFu32, minor <= 0xFFu32;
    assert((((block << 23u32) | (row << 18u32) | (col << 8u32) | minor) & 0xFFu32) == minor) by (bit_vector)
        requires block <= 0x7u32, row <= 0x1Fu32, col <= 0x3FFu32, minor <= 0xFFu32;
}

pub proof fn lemma_versal_far_roundtrip(block: u32, row: u32, col: u32, minor: u32)
    requires
        block <= 0x7u32,
        row <= 0x3Fu32,
        col <= 0x3FFu32,
        minor <= 0xFFu32,
    ensures
        (((block << 24u32) | (row << 18u32) | (col << 8u32) | minor) >> 24u32) == block,
        ((((block << 24u32) | (row << 18u32) | (col << 8u32) | minor) >> 18u32) & 0x3Fu32) == row,
        ((((block << 24u32) | (row << 18u32) | (col << 8u32) | minor) >> 8u32) & 0x3FFu32) == col,
        (((block << 24u32) | (row << 18u32) | (col << 8u32) | minor) & 0xFFu32) == minor,
{
    assert((((block << 24u32) | (row << 18u32) | (col << 8u32) | minor) >> 24u32) == block) by (bit_vector)
        requires block <= 0x7u32, row <= 0x3Fu32, col <= 0x3FFu32, minor <= 0xFFu32;
    assert(((((block << 24u32) | (row << 18u32) | (col << 8u32) | minor) >> 18u32) & 0x3Fu32) == row) by (bit_vector)
        requires block <= 0x7u32, row <= 0x3Fu32, col <= 0x3FFu32, minor <= 0xFFu32;
    assert(((((block << 24u32) | (row << 18u32) | (col << 8u32) | minor) >> 8u32) & 0x3FFu32) == col) by (bit_vector)
        requires block <= 0x7u32, row <= 0x3Fu32, col <= 0x3FFu32, minor <= 0xFFu32;
    assert((((block << 24u32) | (row << 18u32) | (col << 8u32) | minor) & 0xFFu32) == minor) by (bit_vector)
        requires block <= 0x7u32, row <= 0x3Fu32, col <= 0x3FFu32, minor <= 0xFFu32;
}

pub proof fn lemma_db_latch_roundtrip_and_absorbing(faulted: bool, commits: u32)
    ensures
        ((spec_pack_db_latch(faulted, commits) & DB_FAULT_BIT) != 0u64) == faulted,
        (spec_pack_db_latch(faulted, commits) & 0xFFFF_FFFFu64) == (commits as u64),
        faulted ==> ((spec_pack_db_latch(true, commits) & DB_FAULT_BIT) != 0u64),
{
    let flag: u64 = if faulted { DB_FAULT_BIT } else { 0u64 };
    assert((((flag | (commits as u64)) & 0x8000_0000_0000_0000u64) != 0u64) == (flag != 0u64)) by (bit_vector)
        requires flag == 0u64 || flag == 0x8000_0000_0000_0000u64, (commits as u64) <= 0xFFFF_FFFFu64;
    assert(((flag | (commits as u64)) & 0xFFFF_FFFFu64) == (commits as u64)) by (bit_vector)
        requires flag == 0u64 || flag == 0x8000_0000_0000_0000u64, (commits as u64) <= 0xFFFF_FFFFu64;
}

pub proof fn lemma_protected_frame_always_denied(addr: u32, start: u32, count: u32)
    ensures
        !spec_is_frame_allowed(addr, start, count, true),
{
}

pub proof fn lemma_amd_frame_words_bounded()
    ensures
        WORDS_PER_FRAME_7SERIES <= MAX_WORDS_PER_FRAME,
        WORDS_PER_FRAME_USPLUS <= MAX_WORDS_PER_FRAME,
        WORDS_PER_FRAME_VERSAL <= MAX_WORDS_PER_FRAME,
        MAX_DEVICE_TILES > 0usize,
        AMD_IDCODE_MASK == 0x0FFF_FFFFu32,
{
}

} // verus!

fn main() {}
