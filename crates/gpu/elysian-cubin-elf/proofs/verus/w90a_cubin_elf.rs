//! Verus invariants for `crates/elysian-cubin-elf` (`DAB-1603`, `M33`):
//! decompression-bomb ratio bounds, fatbin/ELF64 constants, 3-tier artifact
//! routing precedence, and packed single-word `AtomicCubinCacheLatch` bit-vector
//! bijections and absorbing fault semantics.

use vstd::prelude::*;

verus! {

pub const MAX_COMPRESSED_BYTES: usize = 4_194_304;
pub const MAX_DECOMPRESSED_BYTES: usize = 16_777_216;
pub const MAX_COMPRESSION_RATIO: usize = 64;
pub const FATBIN_MAGIC: u32 = 0xBA55_ED50;
pub const FATBIN_VERSION: u16 = 1;
pub const FATBIN_HEADER_LEN: usize = 16;
pub const MAX_FATBIN_ENTRIES: usize = 128;
pub const EM_CUDA: u16 = 190;
pub const MAX_ELF_SECTIONS: usize = 1024;
pub const MAX_NV_INFO_RECORDS: usize = 4096;
pub const MAX_SECTION_NAME_LEN: usize = 256;
pub const CACHE_LATCH_FAULT_BIT: u64 = 0x8000_0000_0000_0000u64;
pub const CACHE_TIER_COUNTER_MASK: u64 = 0x001F_FFFFu64;
pub const CACHE_PTX_SHIFT: u32 = 21;
pub const CACHE_NATIVE_SHIFT: u32 = 42;

pub open spec fn spec_budget_ok(comp: int, uncomp: int) -> bool {
    0 <= comp && comp <= (MAX_COMPRESSED_BYTES as int)
        && 0 <= uncomp && uncomp <= (MAX_DECOMPRESSED_BYTES as int)
        && (uncomp == 0 || (comp > 0 && uncomp <= comp * (MAX_COMPRESSION_RATIO as int)))
}

pub open spec fn spec_route_tier(
    has_native: bool,
    has_ptx: bool,
    has_cubin: bool,
    allow_sass: bool,
) -> int {
    if has_native {
        1
    } else if has_ptx {
        2
    } else if has_cubin && allow_sass {
        3
    } else {
        0
    }
}

pub open spec fn spec_pack_latch(faulted: bool, n: u32, p: u32, s: u32) -> u64 {
    let base: u64 = ((n as u64 & 0x001F_FFFFu64) << 42u64)
        | ((p as u64 & 0x001F_FFFFu64) << 21u64)
        | (s as u64 & 0x001F_FFFFu64);
    if faulted { base | 0x8000_0000_0000_0000u64 } else { base }
}

pub open spec fn spec_can_record(faulted: bool, counter: u32) -> bool {
    !faulted && (counter as u64) < CACHE_TIER_COUNTER_MASK
}

proof fn proof_latch_fields_disjoint()
    ensures
        (CACHE_LATCH_FAULT_BIT & (CACHE_TIER_COUNTER_MASK << 42u64)) == 0u64,
        (CACHE_LATCH_FAULT_BIT & (CACHE_TIER_COUNTER_MASK << 21u64)) == 0u64,
        (CACHE_LATCH_FAULT_BIT & CACHE_TIER_COUNTER_MASK) == 0u64,
        ((CACHE_TIER_COUNTER_MASK << 42u64) & (CACHE_TIER_COUNTER_MASK << 21u64)) == 0u64,
        ((CACHE_TIER_COUNTER_MASK << 42u64) & CACHE_TIER_COUNTER_MASK) == 0u64,
        ((CACHE_TIER_COUNTER_MASK << 21u64) & CACHE_TIER_COUNTER_MASK) == 0u64,
        (CACHE_LATCH_FAULT_BIT
            | (CACHE_TIER_COUNTER_MASK << 42u64)
            | (CACHE_TIER_COUNTER_MASK << 21u64)
            | CACHE_TIER_COUNTER_MASK) == u64::MAX,
{
    assert((0x8000_0000_0000_0000u64 & (0x001F_FFFFu64 << 42u64)) == 0u64) by (bit_vector);
    assert((0x8000_0000_0000_0000u64 & (0x001F_FFFFu64 << 21u64)) == 0u64) by (bit_vector);
    assert((0x8000_0000_0000_0000u64 & 0x001F_FFFFu64) == 0u64) by (bit_vector);
    assert(((0x001F_FFFFu64 << 42u64) & (0x001F_FFFFu64 << 21u64)) == 0u64) by (bit_vector);
    assert(((0x001F_FFFFu64 << 42u64) & 0x001F_FFFFu64) == 0u64) by (bit_vector);
    assert(((0x001F_FFFFu64 << 21u64) & 0x001F_FFFFu64) == 0u64) by (bit_vector);
    assert((0x8000_0000_0000_0000u64
        | (0x001F_FFFFu64 << 42u64)
        | (0x001F_FFFFu64 << 21u64)
        | 0x001F_FFFFu64) == u64::MAX) by (bit_vector);
}

proof fn proof_latch_pack_unpack_roundtrip(faulted: bool, n: u32, p: u32, s: u32)
    ensures
        ((spec_pack_latch(faulted, n, p, s) & CACHE_LATCH_FAULT_BIT) != 0u64) == faulted,
        ((spec_pack_latch(faulted, n, p, s) >> 42u64) & CACHE_TIER_COUNTER_MASK) == (n as u64 & CACHE_TIER_COUNTER_MASK),
        ((spec_pack_latch(faulted, n, p, s) >> 21u64) & CACHE_TIER_COUNTER_MASK) == (p as u64 & CACHE_TIER_COUNTER_MASK),
        (spec_pack_latch(faulted, n, p, s) & CACHE_TIER_COUNTER_MASK) == (s as u64 & CACHE_TIER_COUNTER_MASK),
{
    let base: u64 = ((n as u64 & 0x001F_FFFFu64) << 42u64)
        | ((p as u64 & 0x001F_FFFFu64) << 21u64)
        | (s as u64 & 0x001F_FFFFu64);
    let w: u64 = if faulted { base | 0x8000_0000_0000_0000u64 } else { base };
    assert(((w & 0x8000_0000_0000_0000u64) != 0u64) == faulted) by (bit_vector)
        requires
            base == (((n as u64 & 0x001F_FFFFu64) << 42u64)
                | ((p as u64 & 0x001F_FFFFu64) << 21u64)
                | (s as u64 & 0x001F_FFFFu64)),
            w == (if faulted { base | 0x8000_0000_0000_0000u64 } else { base });
    assert(((w >> 42u64) & 0x001F_FFFFu64) == (n as u64 & 0x001F_FFFFu64)) by (bit_vector)
        requires
            base == (((n as u64 & 0x001F_FFFFu64) << 42u64)
                | ((p as u64 & 0x001F_FFFFu64) << 21u64)
                | (s as u64 & 0x001F_FFFFu64)),
            w == (if faulted { base | 0x8000_0000_0000_0000u64 } else { base });
    assert(((w >> 21u64) & 0x001F_FFFFu64) == (p as u64 & 0x001F_FFFFu64)) by (bit_vector)
        requires
            base == (((n as u64 & 0x001F_FFFFu64) << 42u64)
                | ((p as u64 & 0x001F_FFFFu64) << 21u64)
                | (s as u64 & 0x001F_FFFFu64)),
            w == (if faulted { base | 0x8000_0000_0000_0000u64 } else { base });
    assert((w & 0x001F_FFFFu64) == (s as u64 & 0x001F_FFFFu64)) by (bit_vector)
        requires
            base == (((n as u64 & 0x001F_FFFFu64) << 42u64)
                | ((p as u64 & 0x001F_FFFFu64) << 21u64)
                | (s as u64 & 0x001F_FFFFu64)),
            w == (if faulted { base | 0x8000_0000_0000_0000u64 } else { base });
}

proof fn proof_fault_latch_absorbing(counter: u32)
    ensures
        !spec_can_record(true, counter),
{
}

proof fn proof_counter_increment_in_range(counter: u32)
    requires
        spec_can_record(false, counter),
    ensures
        ((counter as u64) + 1) <= CACHE_TIER_COUNTER_MASK,
{
}

proof fn proof_decompression_budget_blocks_zero_source(uncomp: int)
    requires
        uncomp > 0,
    ensures
        !spec_budget_ok(0, uncomp),
{
}

proof fn proof_decompression_budget_blocks_ratio_bomb(comp: int, uncomp: int)
    requires
        comp > 0,
        uncomp > comp * (MAX_COMPRESSION_RATIO as int),
    ensures
        !spec_budget_ok(comp, uncomp),
{
}

proof fn proof_decompression_budget_accepts_zero_output(comp: int)
    requires
        0 <= comp && comp <= (MAX_COMPRESSED_BYTES as int),
    ensures
        spec_budget_ok(comp, 0),
{
}

proof fn proof_decompression_budget_monotone(comp: int, uncomp1: int, uncomp2: int)
    requires
        spec_budget_ok(comp, uncomp2),
        0 <= uncomp1 && uncomp1 <= uncomp2,
    ensures
        spec_budget_ok(comp, uncomp1),
{
}

proof fn proof_route_prefers_native(has_ptx: bool, has_cubin: bool, allow_sass: bool)
    ensures
        spec_route_tier(true, has_ptx, has_cubin, allow_sass) == 1,
{
}

proof fn proof_route_prefers_ptx_over_sass(has_cubin: bool, allow_sass: bool)
    ensures
        spec_route_tier(false, true, has_cubin, allow_sass) == 2,
{
}

proof fn proof_route_blocks_sass_without_opt_in()
    ensures
        spec_route_tier(false, false, true, false) == 0,
{
}

proof fn proof_route_selects_sass_with_opt_in()
    ensures
        spec_route_tier(false, false, true, true) == 3,
{
}

proof fn proof_em_cuda_nonzero()
    ensures
        EM_CUDA > 0,
        FATBIN_HEADER_LEN == 16,
{
}

} // verus!

fn main() {}
