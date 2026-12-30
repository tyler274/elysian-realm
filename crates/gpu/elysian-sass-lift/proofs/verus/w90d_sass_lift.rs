// Standalone Verus formal model for Wave 90 Track 90D (DAB-1606):
// Clean-room SASS CFG/BSSY/BSYNC nesting bound, checked BDA & Workgroup
// memory lowering guards, and SPIR-V 1.6 instruction/header encoding.

#[allow(unused_imports)]
use vstd::prelude::*;

verus! {

pub const SPIRV_MAGIC: u32 = 0x0723_0203u32;
pub const SPIRV_VERSION_1_6: u32 = 0x0001_0600u32;
pub const SPIRV_GENERATOR_ELYSIA: u32 = 0x454C_5953u32;
pub const MAX_STRUCTURED_CFG_DEPTH: u32 = 64u32;
pub const MAX_CFG_BLOCKS: usize = 4_096usize;
pub const MAX_WORKGROUP_BYTES: u32 = 49_152u32;

pub open spec fn spec_depth_push_ok(depth: u32) -> bool {
    depth < MAX_STRUCTURED_CFG_DEPTH
}

pub fn check_structured_depth_push(depth: u32) -> (next: Option<u32>)
    ensures
        match next {
            Some(n) => depth < MAX_STRUCTURED_CFG_DEPTH && n == depth + 1 && n <= MAX_STRUCTURED_CFG_DEPTH,
            None => depth >= MAX_STRUCTURED_CFG_DEPTH,
        },
{
    if depth >= MAX_STRUCTURED_CFG_DEPTH {
        None
    } else {
        Some(depth + 1)
    }
}

pub open spec fn spec_workgroup_offset_ok(byte_offset: u32, shared_bytes: u32) -> bool {
    shared_bytes > 0u32
        && shared_bytes <= MAX_WORKGROUP_BYTES
        && shared_bytes % 4u32 == 0u32
        && byte_offset % 4u32 == 0u32
        && (byte_offset as int) + 4 <= (shared_bytes as int)
}

pub fn check_workgroup_offset(byte_offset: u32, shared_bytes: u32) -> (ok: bool)
    ensures
        ok == spec_workgroup_offset_ok(byte_offset, shared_bytes),
{
    if shared_bytes == 0u32 || shared_bytes > MAX_WORKGROUP_BYTES {
        return false;
    }
    if shared_bytes % 4u32 != 0u32 || byte_offset % 4u32 != 0u32 {
        return false;
    }
    match byte_offset.checked_add(4u32) {
        Some(end) => end <= shared_bytes,
        None => false,
    }
}

pub open spec fn spec_bda_offset_ok(byte_offset: u64, bound_bytes: u64) -> bool {
    byte_offset % 4u64 == 0u64 && (byte_offset as int) + 4 <= (bound_bytes as int)
}

pub fn check_bda_offset(byte_offset: u64, bound_bytes: u64) -> (ok: bool)
    ensures
        ok == spec_bda_offset_ok(byte_offset, bound_bytes),
{
    if byte_offset % 4u64 != 0u64 {
        return false;
    }
    match byte_offset.checked_add(4u64) {
        Some(end) => end <= bound_bytes,
        None => false,
    }
}

pub open spec fn spec_bssy_balance_step(depth: u32, is_bssy: bool) -> Option<u32> {
    if is_bssy {
        if depth < MAX_STRUCTURED_CFG_DEPTH {
            Some((depth + 1) as u32)
        } else {
            None
        }
    } else {
        if depth > 0u32 {
            Some((depth - 1) as u32)
        } else {
            None
        }
    }
}

pub proof fn proof_bssy_bsync_preserves_bound(depth: u32)
    requires
        depth <= MAX_STRUCTURED_CFG_DEPTH,
    ensures
        match spec_bssy_balance_step(depth, true) {
            Some(d) => d <= MAX_STRUCTURED_CFG_DEPTH && d > 0u32,
            None => depth == MAX_STRUCTURED_CFG_DEPTH,
        },
        match spec_bssy_balance_step(depth, false) {
            Some(d) => d < depth && d < MAX_STRUCTURED_CFG_DEPTH,
            None => depth == 0u32,
        },
{
}

pub fn encode_op(word_count: u16, opcode: u16) -> (word: u32)
    ensures
        ((word >> 16) as u16) == word_count,
        ((word & 0xffffu32) as u16) == opcode,
{
    let w = ((word_count as u32) << 16) | (opcode as u32);
    proof {
        assert(((((word_count as u32) << 16) | (opcode as u32)) >> 16) as u16 == word_count)
            by (bit_vector);
        assert(((((word_count as u32) << 16) | (opcode as u32)) & 0xffffu32) as u16 == opcode)
            by (bit_vector);
    }
    w
}

pub proof fn proof_constants_consistent()
    ensures
        SPIRV_MAGIC == 0x0723_0203u32,
        SPIRV_VERSION_1_6 == 0x0001_0600u32,
        SPIRV_GENERATOR_ELYSIA == 0x454C_5953u32,
        MAX_STRUCTURED_CFG_DEPTH == 64u32,
        MAX_CFG_BLOCKS == 4_096usize,
        MAX_WORKGROUP_BYTES == 49_152u32,
{
}

} // verus!

fn main() {}
