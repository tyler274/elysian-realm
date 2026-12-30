// Standalone Verus formal model for Wave 90 Track 90B (DAB-1604):
// Clean-room SM75/SM80/SM89/SM90 SASS IR register/control-word bounds,
// fail-closed opcode gating, and 128-bit container stream framing.

#[allow(unused_imports)]
use vstd::prelude::*;

verus! {

pub const SASS_INST_BYTES: usize = 16usize;
pub const MAX_DECODE_INSTS: usize = 65_536usize;
pub const MAX_GPR_INDEX: u8 = 255u8;
pub const MAX_UGPR_INDEX: u8 = 63u8;
pub const MAX_PRED_INDEX: u8 = 7u8;
pub const MAX_STALL_CYCLES: u8 = 15u8;
pub const NO_BARRIER: u8 = 7u8;
pub const MAX_WAIT_MASK: u8 = 0x3fu8;
pub const MAX_REUSE_MASK: u8 = 0x0fu8;

pub open spec fn spec_ctrl_valid(raw: u32) -> bool {
    let wb = (raw >> 5) & 0x07u32;
    let rb = (raw >> 8) & 0x07u32;
    wb != 6u32 && rb != 6u32
}

pub fn check_ctrl_raw(raw: u32) -> (ok: bool)
    ensures
        ok == spec_ctrl_valid(raw),
{
    let wb = (raw >> 5) & 0x07u32;
    let rb = (raw >> 8) & 0x07u32;
    wb != 6u32 && rb != 6u32
}

pub proof fn proof_ctrl_rejects_reserved_barrier_six()
    ensures
        !spec_ctrl_valid(6u32 << 5),
        !spec_ctrl_valid(6u32 << 8),
        spec_ctrl_valid((7u32 << 5) | (7u32 << 8) | 1u32),
{
    assert((((6u32 << 5) >> 5) & 0x07u32) == 6u32) by (bit_vector);
    assert((((6u32 << 8) >> 8) & 0x07u32) == 6u32) by (bit_vector);
    assert((((((7u32 << 5) | (7u32 << 8) | 1u32) >> 5) & 0x07u32) != 6u32)) by (bit_vector);
    assert((((((7u32 << 5) | (7u32 << 8) | 1u32) >> 8) & 0x07u32) != 6u32)) by (bit_vector);
}

pub open spec fn spec_stream_framing_ok(len: usize) -> bool {
    len == 0 || (len >= SASS_INST_BYTES && len % SASS_INST_BYTES == 0 && len / SASS_INST_BYTES <= MAX_DECODE_INSTS)
}

pub fn check_stream_framing(len: usize) -> (ok: bool)
    ensures
        ok == spec_stream_framing_ok(len),
{
    if len == 0 {
        return true;
    }
    if len < SASS_INST_BYTES {
        return false;
    }
    if len % SASS_INST_BYTES != 0 {
        return false;
    }
    len / SASS_INST_BYTES <= MAX_DECODE_INSTS
}

pub open spec fn spec_reg_index_valid(kind: u8, idx: u8) -> bool {
    if kind == 1u8 {
        true
    } else if kind == 2u8 {
        idx <= MAX_UGPR_INDEX
    } else if kind == 3u8 || kind == 4u8 {
        idx <= MAX_PRED_INDEX
    } else {
        false
    }
}

pub fn check_reg_index(kind: u8, idx: u8) -> (ok: bool)
    ensures
        ok == spec_reg_index_valid(kind, idx),
{
    if kind == 1u8 {
        true
    } else if kind == 2u8 {
        idx <= MAX_UGPR_INDEX
    } else if kind == 3u8 || kind == 4u8 {
        idx <= MAX_PRED_INDEX
    } else {
        false
    }
}

pub fn check_wmma_arch_gate(sm: u16) -> (allowed: bool)
    ensures
        allowed == (sm == 80u16 || sm == 89u16 || sm == 90u16),
{
    sm == 80u16 || sm == 89u16 || sm == 90u16
}

pub proof fn proof_constants_consistent()
    ensures
        SASS_INST_BYTES == 16usize,
        MAX_DECODE_INSTS == 65_536usize,
        MAX_GPR_INDEX == 255u8,
        MAX_UGPR_INDEX == 63u8,
        MAX_PRED_INDEX == 7u8,
        MAX_STALL_CYCLES == 15u8,
        NO_BARRIER == 7u8,
        MAX_WAIT_MASK == 0x3fu8,
        MAX_REUSE_MASK == 0x0fu8,
{
}

} // verus!

fn main() {}
