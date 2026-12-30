use vstd::prelude::*;

verus! {

pub const MAX_GRAPH_NODES: usize = 128;
pub const MAX_GRAPH_EDGES: usize = 512;
pub const NODE_FAULT_BIT: u64 = 0x8000_0000_0000_0000;
pub const NODE_ACTIVE_BIT: u64 = 0x4000_0000_0000_0000;
pub const NODE_GEN_MASK: u64 = 0xFFFF_FFFF;

pub const RATIO_ONE_Q16: i64 = 65_536;
pub const MAX_DLL_DRIFT_Q16: i64 = 3_276;
pub const RATIO_MIN_Q16: i64 = 62_260;
pub const RATIO_MAX_Q16: i64 = 68_812;

pub const SAMPLE_RATE_44K1: u32 = 44_100;
pub const MIN_RESAMPLER_TAPS: u16 = 4;
pub const MAX_RESAMPLER_TAPS: u16 = 64;

pub open spec fn spec_clamp_ratio_q16(raw: i64) -> i64 {
    if raw < RATIO_MIN_Q16 {
        RATIO_MIN_Q16
    } else if raw > RATIO_MAX_Q16 {
        RATIO_MAX_Q16
    } else {
        raw
    }
}

pub open spec fn spec_pack_node_activation(faulted: bool, active: bool, gen: u32) -> u64 {
    (if faulted { NODE_FAULT_BIT } else { 0u64 })
        | (if active { NODE_ACTIVE_BIT } else { 0u64 })
        | (gen as u64)
}

pub proof fn lemma_dll_ratio_clamped_and_valid(raw: i64)
    ensures
        RATIO_MIN_Q16 == RATIO_ONE_Q16 - MAX_DLL_DRIFT_Q16,
        RATIO_MAX_Q16 == RATIO_ONE_Q16 + MAX_DLL_DRIFT_Q16,
        spec_clamp_ratio_q16(raw) >= RATIO_MIN_Q16,
        spec_clamp_ratio_q16(raw) <= RATIO_MAX_Q16,
        spec_clamp_ratio_q16(spec_clamp_ratio_q16(raw)) == spec_clamp_ratio_q16(raw),
{
}

pub proof fn lemma_node_activation_roundtrip_and_fault_absorbing(
    faulted: bool,
    active: bool,
    gen: u32,
)
    ensures
        ((spec_pack_node_activation(faulted, active, gen) & NODE_FAULT_BIT) != 0u64) == faulted,
        ((spec_pack_node_activation(faulted, active, gen) & NODE_ACTIVE_BIT) != 0u64) == active,
        (spec_pack_node_activation(faulted, active, gen) & NODE_GEN_MASK) == (gen as u64),
        faulted ==> ((spec_pack_node_activation(true, false, gen) & NODE_FAULT_BIT) != 0u64),
{
    let f: u64 = if faulted { NODE_FAULT_BIT } else { 0u64 };
    let a: u64 = if active { NODE_ACTIVE_BIT } else { 0u64 };
    assert((((f | a | (gen as u64)) & 0x8000_0000_0000_0000u64) != 0u64) == (f != 0u64)) by (bit_vector)
        requires
            f == 0u64 || f == 0x8000_0000_0000_0000u64,
            a == 0u64 || a == 0x4000_0000_0000_0000u64,
            (gen as u64) <= 0xFFFF_FFFFu64;
    assert((((f | a | (gen as u64)) & 0x4000_0000_0000_0000u64) != 0u64) == (a != 0u64)) by (bit_vector)
        requires
            f == 0u64 || f == 0x8000_0000_0000_0000u64,
            a == 0u64 || a == 0x4000_0000_0000_0000u64,
            (gen as u64) <= 0xFFFF_FFFFu64;
    assert(((f | a | (gen as u64)) & 0xFFFF_FFFFu64) == (gen as u64)) by (bit_vector)
        requires
            f == 0u64 || f == 0x8000_0000_0000_0000u64,
            a == 0u64 || a == 0x4000_0000_0000_0000u64,
            (gen as u64) <= 0xFFFF_FFFFu64;
    assert(((0x8000_0000_0000_0000u64 | 0u64 | (gen as u64)) & 0x8000_0000_0000_0000u64) != 0u64) by (bit_vector);
}

pub proof fn lemma_graph_and_resampler_bounds()
    ensures
        MAX_GRAPH_NODES == 128usize,
        MAX_GRAPH_EDGES == 512usize,
        MIN_RESAMPLER_TAPS <= MAX_RESAMPLER_TAPS,
        SAMPLE_RATE_44K1 == 44_100u32,
{
}

} // verus!

fn main() {}
