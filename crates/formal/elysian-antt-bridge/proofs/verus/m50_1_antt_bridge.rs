// Standalone Verus formal specification for M50.1 (DAB-3414):
// Pure-safe `elysian-antt-bridge` bounds, absorbing fault latch packing,
// cache configuration invariants, and clean-cache axiom/error gating.

use vstd::prelude::*;

verus! {

pub const MAX_CACHE_PATH_BYTES: usize = 512;
pub const MAX_CACHE_BYTES: u64 = 17_179_869_184u64;
pub const MAX_CONCURRENT_JOBS: u32 = 64;
pub const MAX_PROJECT_BYTES: usize = 65_536;
pub const MAX_MODULES: usize = 256;
pub const MAX_MODULE_DEPS: usize = 32;
pub const MAX_SHOW_BYTES: usize = 131_072;
pub const MAX_SHOW_LINES: usize = 2_048;
pub const MAX_AXIOMS: usize = 64;
pub const MAX_EXTENSIONS: usize = 64;
pub const MAX_LSP_BODY_BYTES: usize = 524_288;
pub const MAX_LSP_HEADERS: usize = 32;
pub const MAX_LSP_HEADER_LINE_BYTES: usize = 1_024;
pub const ANTT_FAULT_BIT: u64 = 0x8000_0000_0000_0000u64;
pub const ANTT_EPOCH_MASK: u64 = 0x7FFF_FFFFu64;
pub const ANTT_ACTIVE_MASK: u64 = 0xFFFF_FFFFu64;

pub open spec fn spec_pack(faulted: bool, epoch: u32, active: u32) -> u64 {
    let f = if faulted { ANTT_FAULT_BIT } else { 0u64 };
    let e = ((epoch as u64) & ANTT_EPOCH_MASK) << 32;
    let a = (active as u64) & ANTT_ACTIVE_MASK;
    f | e | a
}

pub open spec fn spec_faulted(w: u64) -> bool {
    (w & ANTT_FAULT_BIT) != 0u64
}

pub open spec fn spec_epoch(w: u64) -> u32 {
    ((w >> 32) & ANTT_EPOCH_MASK) as u32
}

pub open spec fn spec_active(w: u64) -> u32 {
    (w & ANTT_ACTIVE_MASK) as u32
}

pub open spec fn spec_cache_cfg_ok(max_bytes: u64, max_jobs: u32, offline: bool) -> bool {
    max_bytes > 0u64 && max_bytes <= MAX_CACHE_BYTES
        && max_jobs > 0u32 && max_jobs <= MAX_CONCURRENT_JOBS
        && offline
}

pub open spec fn spec_policy_gate_ok(error_count: u64, all_axioms_ok: bool, all_exts_ok: bool) -> bool {
    error_count == 0u64 && all_axioms_ok && all_exts_ok
}

pub proof fn lemma_latch_bits_disjoint()
    ensures
        (ANTT_FAULT_BIT & ANTT_ACTIVE_MASK) == 0u64,
        (ANTT_FAULT_BIT & (ANTT_EPOCH_MASK << 32)) == 0u64,
        (ANTT_ACTIVE_MASK & (ANTT_EPOCH_MASK << 32)) == 0u64,
{
    assert((0x8000_0000_0000_0000u64 & 0xFFFF_FFFFu64) == 0u64) by (bit_vector);
    assert((0x8000_0000_0000_0000u64 & (0x7FFF_FFFFu64 << 32)) == 0u64) by (bit_vector);
    assert((0xFFFF_FFFFu64 & (0x7FFF_FFFFu64 << 32)) == 0u64) by (bit_vector);
}

pub proof fn lemma_pack_unpack_roundtrip(faulted: bool, epoch: u32, active: u32)
    requires epoch <= 0x7FFF_FFFFu32,
    ensures
        spec_faulted(spec_pack(faulted, epoch, active)) == faulted,
        spec_epoch(spec_pack(faulted, epoch, active)) == epoch,
        spec_active(spec_pack(faulted, epoch, active)) == active,
{
    if faulted {
        assert(spec_pack(true, epoch, active) == (0x8000_0000_0000_0000u64 | (((epoch as u64) & 0x7FFF_FFFFu64) << 32) | ((active as u64) & 0xFFFF_FFFFu64)));
        assert(
            ((0x8000_0000_0000_0000u64 | (((epoch as u64) & 0x7FFF_FFFFu64) << 32) | ((active as u64) & 0xFFFF_FFFFu64)) & 0x8000_0000_0000_0000u64) != 0u64
        ) by (bit_vector);
        assert(
            ((0x8000_0000_0000_0000u64 | (((epoch as u64) & 0x7FFF_FFFFu64) << 32) | ((active as u64) & 0xFFFF_FFFFu64)) & 0xFFFF_FFFFu64) as u32 == active
        ) by (bit_vector);
        assert(
            epoch <= 0x7FFF_FFFFu32 ==>
            (((0x8000_0000_0000_0000u64 | (((epoch as u64) & 0x7FFF_FFFFu64) << 32) | ((active as u64) & 0xFFFF_FFFFu64)) >> 32) & 0x7FFF_FFFFu64) as u32 == epoch
        ) by (bit_vector);
    } else {
        assert(spec_pack(false, epoch, active) == (0u64 | (((epoch as u64) & 0x7FFF_FFFFu64) << 32) | ((active as u64) & 0xFFFF_FFFFu64)));
        assert(
            ((0u64 | (((epoch as u64) & 0x7FFF_FFFFu64) << 32) | ((active as u64) & 0xFFFF_FFFFu64)) & 0x8000_0000_0000_0000u64) == 0u64
        ) by (bit_vector);
        assert(
            ((0u64 | (((epoch as u64) & 0x7FFF_FFFFu64) << 32) | ((active as u64) & 0xFFFF_FFFFu64)) & 0xFFFF_FFFFu64) as u32 == active
        ) by (bit_vector);
        assert(
            epoch <= 0x7FFF_FFFFu32 ==>
            (((0u64 | (((epoch as u64) & 0x7FFF_FFFFu64) << 32) | ((active as u64) & 0xFFFF_FFFFu64)) >> 32) & 0x7FFF_FFFFu64) as u32 == epoch
        ) by (bit_vector);
    }
}

pub proof fn lemma_trip_fault_absorbing(cur: u64)
    ensures spec_faulted(cur | ANTT_FAULT_BIT),
{
    assert(((cur | 0x8000_0000_0000_0000u64) & 0x8000_0000_0000_0000u64) != 0u64) by (bit_vector);
}

pub proof fn lemma_cache_cfg_requires_offline(max_bytes: u64, max_jobs: u32)
    ensures !spec_cache_cfg_ok(max_bytes, max_jobs, false),
{
}

pub proof fn lemma_policy_gate_rejects_errors(error_count: u64, all_axioms_ok: bool, all_exts_ok: bool)
    requires error_count > 0u64,
    ensures !spec_policy_gate_ok(error_count, all_axioms_ok, all_exts_ok),
{
}

pub proof fn lemma_bounds_consistent()
    ensures
        MAX_CACHE_PATH_BYTES == 512,
        MAX_CACHE_BYTES == 17_179_869_184u64,
        MAX_CONCURRENT_JOBS == 64,
        MAX_PROJECT_BYTES == 65_536,
        MAX_MODULES == 256,
        MAX_MODULE_DEPS == 32,
        MAX_SHOW_BYTES == 131_072,
        MAX_SHOW_LINES == 2_048,
        MAX_AXIOMS == 64,
        MAX_EXTENSIONS == 64,
        MAX_LSP_BODY_BYTES == 524_288,
        MAX_LSP_HEADERS == 32,
        MAX_LSP_HEADER_LINE_BYTES == 1_024,
{
}

} // verus!

fn main() {}
