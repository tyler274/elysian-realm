use vstd::prelude::*;

verus! {

// Mirrored constants verified by scripts/check-proof-drift.py via
// formal/proof-manifest.d/w96f-m37-perf.toml (binding = "model-bound").
pub const AUDIO_FAULT_BIT: u64 = 0x8000_0000_0000_0000;
pub const AUDIO_XRUN_MASK: u64 = 0xFFFF_FFFF;
pub const MAX_RING_CAPACITY: usize = 65_536;
pub const MAX_QUANTUM_NS: u64 = 2_000_000;
pub const SAMPLE_RATE_48K: u32 = 48_000;
pub const SAMPLE_RATE_96K: u32 = 96_000;
pub const SAMPLE_RATE_192K: u32 = 192_000;

pub const MAX_POD_DEPTH: usize = 16;
pub const MAX_POD_BYTES: usize = 65_536;
pub const POD_ALIGN: usize = 8;
pub const PW_HEADER_BYTES: usize = 16;
pub const MAX_MSG_BYTES: u32 = 1_048_576;
pub const MAX_FDS_PER_MSG: u32 = 16;

pub const MAX_GRAPH_NODES: usize = 128;
pub const MAX_GRAPH_EDGES: usize = 512;
pub const NODE_FAULT_BIT: u64 = 0x8000_0000_0000_0000;
pub const NODE_ACTIVE_BIT: u64 = 0x4000_0000_0000_0000;
pub const NODE_GEN_MASK: u64 = 0xFFFF_FFFF;
pub const RATIO_ONE_Q16: i64 = 65_536;
pub const RATIO_MIN_Q16: i64 = 62_260;
pub const RATIO_MAX_Q16: i64 = 68_812;
pub const SAMPLE_RATE_44K1: u32 = 44_100;
pub const MIN_RESAMPLER_TAPS: u16 = 4;
pub const MAX_RESAMPLER_TAPS: u16 = 64;

pub open spec fn spec_pack_audio_latch(faulted: bool, xruns: u32) -> u64 {
    (if faulted { AUDIO_FAULT_BIT } else { 0u64 }) | (xruns as u64)
}

pub open spec fn spec_pack_node_activation(faulted: bool, active: bool, epoch: u32) -> u64 {
    (if faulted { NODE_FAULT_BIT } else { 0u64 })
        | (if active { NODE_ACTIVE_BIT } else { 0u64 })
        | (epoch as u64)
}

pub open spec fn spec_quantum_ns(rate_hz: nat, frames: nat) -> nat
    recommends rate_hz > 0,
{
    (frames * 1_000_000_000nat) / rate_hz
}

pub open spec fn spec_clamp_ratio_q16(raw: i64) -> i64 {
    if raw < RATIO_MIN_Q16 {
        RATIO_MIN_Q16
    } else if raw > RATIO_MAX_Q16 {
        RATIO_MAX_Q16
    } else {
        raw
    }
}

pub open spec fn spec_align8(len: usize) -> usize
    recommends len <= MAX_POD_BYTES,
{
    ((((len as u64) + 7u64) as u64) & !7u64) as usize
}

pub proof fn lemma_audio_latch_disjoint_and_absorbing(faulted: bool, xruns: u32, other: u64)
    ensures
        ((spec_pack_audio_latch(faulted, xruns) & AUDIO_FAULT_BIT) != 0) == faulted,
        (spec_pack_audio_latch(faulted, xruns) & AUDIO_XRUN_MASK) == (xruns as u64),
        ((spec_pack_audio_latch(true, xruns) | other) & AUDIO_FAULT_BIT) != 0,
{
    assert(
        (((if faulted { 0x8000_0000_0000_0000u64 } else { 0u64 }) | (xruns as u64))
            & 0x8000_0000_0000_0000u64 != 0) == faulted
    ) by (bit_vector);
    assert(
        (((if faulted { 0x8000_0000_0000_0000u64 } else { 0u64 }) | (xruns as u64))
            & 0xFFFF_FFFFu64) == (xruns as u64)
    ) by (bit_vector);
    assert(
        (((0x8000_0000_0000_0000u64 | (xruns as u64)) | other) & 0x8000_0000_0000_0000u64) != 0
    ) by (bit_vector);
}

pub proof fn lemma_node_activation_disjoint_and_absorbing(
    faulted: bool,
    active: bool,
    epoch: u32,
    other: u64,
)
    ensures
        ((spec_pack_node_activation(faulted, active, epoch) & NODE_FAULT_BIT) != 0) == faulted,
        ((spec_pack_node_activation(faulted, active, epoch) & NODE_ACTIVE_BIT) != 0) == active,
        (spec_pack_node_activation(faulted, active, epoch) & NODE_GEN_MASK) == (epoch as u64),
        ((spec_pack_node_activation(true, active, epoch) | other) & NODE_FAULT_BIT) != 0,
{
    assert(
        (((if faulted { 0x8000_0000_0000_0000u64 } else { 0u64 })
            | (if active { 0x4000_0000_0000_0000u64 } else { 0u64 })
            | (epoch as u64)) & 0x8000_0000_0000_0000u64 != 0) == faulted
    ) by (bit_vector);
    assert(
        (((if faulted { 0x8000_0000_0000_0000u64 } else { 0u64 })
            | (if active { 0x4000_0000_0000_0000u64 } else { 0u64 })
            | (epoch as u64)) & 0x4000_0000_0000_0000u64 != 0) == active
    ) by (bit_vector);
    assert(
        (((if faulted { 0x8000_0000_0000_0000u64 } else { 0u64 })
            | (if active { 0x4000_0000_0000_0000u64 } else { 0u64 })
            | (epoch as u64)) & 0xFFFF_FFFFu64) == (epoch as u64)
    ) by (bit_vector);
    assert(
        (((0x8000_0000_0000_0000u64
            | (if active { 0x4000_0000_0000_0000u64 } else { 0u64 })
            | (epoch as u64)) | other) & 0x8000_0000_0000_0000u64) != 0
    ) by (bit_vector);
}

pub proof fn lemma_sub_2ms_quantum_budgets()
    ensures
        spec_quantum_ns(SAMPLE_RATE_44K1 as nat, 88nat) <= (MAX_QUANTUM_NS as nat),
        spec_quantum_ns(SAMPLE_RATE_48K as nat, 96nat) == (MAX_QUANTUM_NS as nat),
        spec_quantum_ns(SAMPLE_RATE_96K as nat, 192nat) == (MAX_QUANTUM_NS as nat),
        spec_quantum_ns(SAMPLE_RATE_192K as nat, 384nat) == (MAX_QUANTUM_NS as nat),
        384usize <= MAX_RING_CAPACITY,
        MIN_RESAMPLER_TAPS <= MAX_RESAMPLER_TAPS,
{
}

pub proof fn lemma_dll_clamp_and_wire_bounds(raw: i64, len: usize)
    requires
        len <= MAX_POD_BYTES,
    ensures
        RATIO_MIN_Q16 <= spec_clamp_ratio_q16(raw) && spec_clamp_ratio_q16(raw) <= RATIO_MAX_Q16,
        RATIO_MIN_Q16 < RATIO_ONE_Q16 && RATIO_ONE_Q16 < RATIO_MAX_Q16,
        spec_align8(len) >= len,
        spec_align8(len) % (POD_ALIGN as usize) == 0,
        spec_align8(len) <= MAX_POD_BYTES,
        MAX_POD_DEPTH == 16usize,
        PW_HEADER_BYTES == 16usize,
        MAX_MSG_BYTES == 1_048_576u32,
        MAX_FDS_PER_MSG == 16u32,
        MAX_GRAPH_NODES == 128usize,
        MAX_GRAPH_EDGES == 512usize,
{
    let _ = spec_align8(len);
    assert(
        ((len as u64) <= 65_536u64)
            ==> ((((((len as u64) + 7u64) as u64) & !7u64) >= (len as u64))
                && ((((((len as u64) + 7u64) as u64) & !7u64) % 8u64) == 0u64)
                && (((((len as u64) + 7u64) as u64) & !7u64) <= 65_536u64))
    ) by (bit_vector);
}

fn main() {}

} // verus!
