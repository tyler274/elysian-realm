use vstd::prelude::*;

verus! {

// Mirrored constants verified by scripts/check-proof-drift.py via
// formal/proof-manifest.d/w91d-sass-perf.toml (binding = "model-bound").
pub const CACHE_LATCH_FAULT_BIT: u64 = 0x8000_0000_0000_0000;
pub const CACHE_TIER_COUNTER_MASK: u64 = 0x001F_FFFF;
pub const CACHE_PTX_SHIFT: u32 = 21;
pub const CACHE_NATIVE_SHIFT: u32 = 42;

pub const MAX_STRUCTURED_CFG_DEPTH: u32 = 64;
pub const MAX_CFG_BLOCKS: usize = 4_096;
pub const MAX_WORKGROUP_BYTES: u32 = 49_152;
pub const SPIRV_VERSION_1_6: u32 = 0x0001_0600;

pub const MAX_OPT_INSTRS: usize = 16_384;

pub const NCCL_MAX_RANKS: usize = 64;
pub const NCCL_MAX_ELEMENTS: usize = 1_048_576;

pub spec const PARITY_BPS: nat = 10_000;

// 0 = NoCompatibleArtifact, 1 = NativeLibFastPath, 2 = FatbinPtx, 3 = StrippedSass.
pub open spec fn spec_route_tier(
    has_native: bool,
    has_ptx: bool,
    has_cubin: bool,
    allow_sass: bool,
) -> u8 {
    if has_native {
        1u8
    } else if has_ptx {
        2u8
    } else if has_cubin && allow_sass {
        3u8
    } else {
        0u8
    }
}

pub open spec fn spec_pack_cache_latch(
    faulted: bool,
    native_hits: u32,
    ptx_hits: u32,
    sass_hits: u32,
) -> u64 {
    (if faulted { CACHE_LATCH_FAULT_BIT } else { 0u64 })
        | ((((native_hits as u64) & CACHE_TIER_COUNTER_MASK) << CACHE_NATIVE_SHIFT))
        | ((((ptx_hits as u64) & CACHE_TIER_COUNTER_MASK) << CACHE_PTX_SHIFT))
        | ((sass_hits as u64) & CACHE_TIER_COUNTER_MASK)
}

pub open spec fn spec_speedup_bps(base_us: nat, cand_us: nat) -> nat
    recommends cand_us > 0,
{
    (base_us * PARITY_BPS) / cand_us
}

pub open spec fn spec_lift_budget_ok(
    depth: u32,
    blocks: usize,
    shared_bytes: u32,
    opt_instrs: usize,
) -> bool {
    depth < MAX_STRUCTURED_CFG_DEPTH
        && blocks <= MAX_CFG_BLOCKS
        && shared_bytes <= MAX_WORKGROUP_BYTES
        && opt_instrs <= MAX_OPT_INSTRS
}

pub open spec fn spec_nccl_bounds_ok(num_ranks: usize, count: usize, root: usize) -> bool {
    num_ranks > 0usize
        && num_ranks <= NCCL_MAX_RANKS
        && count > 0usize
        && count <= NCCL_MAX_ELEMENTS
        && root < num_ranks
}

pub proof fn lemma_router_priority_and_fail_closed(
    has_native: bool,
    has_ptx: bool,
    has_cubin: bool,
    allow_sass: bool,
)
    ensures
        has_native ==> spec_route_tier(has_native, has_ptx, has_cubin, allow_sass) == 1u8,
        (!has_native && has_ptx) ==> spec_route_tier(has_native, has_ptx, has_cubin, allow_sass) == 2u8,
        (!allow_sass) ==> spec_route_tier(has_native, has_ptx, has_cubin, allow_sass) != 3u8,
        (!has_native && !has_ptx && !has_cubin) ==> spec_route_tier(has_native, has_ptx, has_cubin, allow_sass) == 0u8,
        spec_route_tier(has_native, has_ptx, has_cubin, allow_sass) <= 3u8,
{
}

pub proof fn lemma_cache_latch_lanes_disjoint(
    faulted: bool,
    native_hits: u32,
    ptx_hits: u32,
    sass_hits: u32,
)
    requires
        (native_hits as u64) <= CACHE_TIER_COUNTER_MASK,
        (ptx_hits as u64) <= CACHE_TIER_COUNTER_MASK,
        (sass_hits as u64) <= CACHE_TIER_COUNTER_MASK,
    ensures
        ((spec_pack_cache_latch(faulted, native_hits, ptx_hits, sass_hits) >> CACHE_NATIVE_SHIFT)
            & CACHE_TIER_COUNTER_MASK) == (native_hits as u64),
        ((spec_pack_cache_latch(faulted, native_hits, ptx_hits, sass_hits) >> CACHE_PTX_SHIFT)
            & CACHE_TIER_COUNTER_MASK) == (ptx_hits as u64),
        (spec_pack_cache_latch(faulted, native_hits, ptx_hits, sass_hits)
            & CACHE_TIER_COUNTER_MASK) == (sass_hits as u64),
        ((spec_pack_cache_latch(faulted, native_hits, ptx_hits, sass_hits) & CACHE_LATCH_FAULT_BIT) != 0)
            == faulted,
{
    let w = spec_pack_cache_latch(faulted, native_hits, ptx_hits, sass_hits);
    assert(
        (((if faulted { 0x8000_0000_0000_0000u64 } else { 0u64 })
            | (((native_hits as u64) & 0x001F_FFFFu64) << 42u32)
            | (((ptx_hits as u64) & 0x001F_FFFFu64) << 21u32)
            | ((sass_hits as u64) & 0x001F_FFFFu64)) >> 42u32) & 0x001F_FFFFu64
            == (native_hits as u64)
    ) by (bit_vector)
        requires
            (native_hits as u64) <= 0x001F_FFFFu64,
            (ptx_hits as u64) <= 0x001F_FFFFu64,
            (sass_hits as u64) <= 0x001F_FFFFu64;
    assert(
        (((if faulted { 0x8000_0000_0000_0000u64 } else { 0u64 })
            | (((native_hits as u64) & 0x001F_FFFFu64) << 42u32)
            | (((ptx_hits as u64) & 0x001F_FFFFu64) << 21u32)
            | ((sass_hits as u64) & 0x001F_FFFFu64)) >> 21u32) & 0x001F_FFFFu64
            == (ptx_hits as u64)
    ) by (bit_vector)
        requires
            (native_hits as u64) <= 0x001F_FFFFu64,
            (ptx_hits as u64) <= 0x001F_FFFFu64,
            (sass_hits as u64) <= 0x001F_FFFFu64;
    assert(
        (((if faulted { 0x8000_0000_0000_0000u64 } else { 0u64 })
            | (((native_hits as u64) & 0x001F_FFFFu64) << 42u32)
            | (((ptx_hits as u64) & 0x001F_FFFFu64) << 21u32)
            | ((sass_hits as u64) & 0x001F_FFFFu64)) & 0x001F_FFFFu64)
            == (sass_hits as u64)
    ) by (bit_vector)
        requires
            (native_hits as u64) <= 0x001F_FFFFu64,
            (ptx_hits as u64) <= 0x001F_FFFFu64,
            (sass_hits as u64) <= 0x001F_FFFFu64;
    assert(
        ((((if faulted { 0x8000_0000_0000_0000u64 } else { 0u64 })
            | (((native_hits as u64) & 0x001F_FFFFu64) << 42u32)
            | (((ptx_hits as u64) & 0x001F_FFFFu64) << 21u32)
            | ((sass_hits as u64) & 0x001F_FFFFu64)) & 0x8000_0000_0000_0000u64) != 0)
            == faulted
    ) by (bit_vector);
    let _ = w;
}

pub proof fn lemma_cache_fault_bit_absorbing(
    native_hits: u32,
    ptx_hits: u32,
    sass_hits: u32,
    other: u64,
)
    ensures
        ((spec_pack_cache_latch(true, native_hits, ptx_hits, sass_hits) | other)
            & CACHE_LATCH_FAULT_BIT) != 0,
{
    assert(
        (((0x8000_0000_0000_0000u64
            | (((native_hits as u64) & 0x001F_FFFFu64) << 42u32)
            | (((ptx_hits as u64) & 0x001F_FFFFu64) << 21u32)
            | ((sass_hits as u64) & 0x001F_FFFFu64)) | other)
            & 0x8000_0000_0000_0000u64) != 0
    ) by (bit_vector);
}

pub proof fn lemma_speedup_parity_at_equal_latency(x: nat)
    requires
        x > 0,
    ensures
        spec_speedup_bps(x, x) == PARITY_BPS,
{
    assert(((x * 10_000nat) / x) == 10_000nat) by (nonlinear_arith)
        requires x > 0;
}

pub proof fn lemma_speedup_monotonic_faster(base: nat, cand_a: nat, cand_b: nat)
    requires
        0 < cand_a,
        cand_a <= cand_b,
    ensures
        spec_speedup_bps(base, cand_a) >= spec_speedup_bps(base, cand_b),
{
    assert(((base * 10_000nat) / cand_a) >= ((base * 10_000nat) / cand_b)) by (nonlinear_arith)
        requires
            0 < cand_a,
            cand_a <= cand_b;
}

pub proof fn lemma_m33_radeon_vs_lavapipe_witness()
    ensures
        spec_speedup_bps(402_590nat, 258_530nat) == 15_572nat,
        spec_speedup_bps(402_590nat, 258_530nat) > PARITY_BPS,
{
}

pub proof fn lemma_lift_and_nccl_bounds(
    depth: u32,
    blocks: usize,
    shared_bytes: u32,
    opt_instrs: usize,
    num_ranks: usize,
    count: usize,
    root: usize,
)
    requires
        spec_lift_budget_ok(depth, blocks, shared_bytes, opt_instrs),
        spec_nccl_bounds_ok(num_ranks, count, root),
    ensures
        depth + 1u32 <= MAX_STRUCTURED_CFG_DEPTH,
        blocks <= MAX_CFG_BLOCKS,
        shared_bytes <= MAX_WORKGROUP_BYTES,
        opt_instrs <= MAX_OPT_INSTRS,
        SPIRV_VERSION_1_6 == 0x0001_0600u32,
        1usize <= num_ranks && num_ranks <= NCCL_MAX_RANKS,
        1usize <= count && count <= NCCL_MAX_ELEMENTS,
        root < num_ranks,
{
}

pub proof fn lemma_cross_icd_error_triangle(a: int, b: int, c: int, eps: int)
    requires
        eps >= 0,
        -eps <= a - b && a - b <= eps,
        -eps <= b - c && b - c <= eps,
    ensures
        -2 * eps <= a - c && a - c <= 2 * eps,
{
}

fn main() {}

} // verus!
