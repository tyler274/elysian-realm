use vstd::prelude::*;

verus! {

pub const MAX_RING_CAPACITY: usize = 65_536;
pub const MAX_QUANTUM_NS: u64 = 2_000_000;
pub const SAMPLE_RATE_48K: u32 = 48_000;
pub const SAMPLE_RATE_96K: u32 = 96_000;
pub const SAMPLE_RATE_192K: u32 = 192_000;
pub const MAX_SPA_POD_BYTES: usize = 1_048_576;
pub const MAX_CHANNELS: u16 = 32;
pub const MAX_MMAP_PERIODS: u32 = 16;
pub const AUDIO_FAULT_BIT: u64 = 0x8000_0000_0000_0000;
pub const AUDIO_XRUN_MASK: u64 = 0xFFFF_FFFF;

pub open spec fn spec_pack_audio_latch(faulted: bool, xruns: u32) -> u64 {
    (if faulted { AUDIO_FAULT_BIT } else { 0u64 }) | (xruns as u64)
}

pub open spec fn spec_ring_used(head: usize, tail: usize, cap: usize) -> usize {
    if cap == 0usize {
        0usize
    } else {
        let diff: usize = head.wrapping_sub(tail);
        if diff > cap { cap } else { diff }
    }
}

pub open spec fn spec_supported_rate(rate: u32) -> bool {
    rate == SAMPLE_RATE_48K || rate == SAMPLE_RATE_96K || rate == SAMPLE_RATE_192K
}

pub open spec fn spec_deadline_met(elapsed_ns: u64, quantum_ns: u64) -> bool {
    quantum_ns > 0u64 && quantum_ns <= MAX_QUANTUM_NS && elapsed_ns <= quantum_ns
}

pub proof fn lemma_ring_read_write_partition(head: usize, tail: usize, cap: usize)
    requires
        cap <= MAX_RING_CAPACITY,
    ensures
        spec_ring_used(head, tail, cap) <= cap,
        (cap - spec_ring_used(head, tail, cap)) <= cap,
        spec_ring_used(head, tail, cap) + (cap - spec_ring_used(head, tail, cap)) == cap,
{
}

pub proof fn lemma_audio_latch_roundtrip_and_absorbing(faulted: bool, xruns: u32)
    ensures
        ((spec_pack_audio_latch(faulted, xruns) & AUDIO_FAULT_BIT) != 0u64) == faulted,
        (spec_pack_audio_latch(faulted, xruns) & AUDIO_XRUN_MASK) == (xruns as u64),
        faulted ==> (((spec_pack_audio_latch(true, xruns) | AUDIO_FAULT_BIT) & AUDIO_FAULT_BIT) != 0u64),
{
    let flag: u64 = if faulted { AUDIO_FAULT_BIT } else { 0u64 };
    assert((((flag | (xruns as u64)) & 0x8000_0000_0000_0000u64) != 0u64) == (flag != 0u64)) by (bit_vector)
        requires flag == 0u64 || flag == 0x8000_0000_0000_0000u64, (xruns as u64) <= 0xFFFF_FFFFu64;
    assert(((flag | (xruns as u64)) & 0xFFFF_FFFFu64) == (xruns as u64)) by (bit_vector)
        requires flag == 0u64 || flag == 0x8000_0000_0000_0000u64, (xruns as u64) <= 0xFFFF_FFFFu64;
    assert((((0x8000_0000_0000_0000u64 | (xruns as u64)) | 0x8000_0000_0000_0000u64) & 0x8000_0000_0000_0000u64) != 0u64) by (bit_vector);
}

pub proof fn lemma_deadline_and_rate_bounds(elapsed_ns: u64, quantum_ns: u64)
    ensures
        spec_deadline_met(elapsed_ns, quantum_ns) ==> (quantum_ns <= MAX_QUANTUM_NS && elapsed_ns <= MAX_QUANTUM_NS),
        spec_supported_rate(SAMPLE_RATE_48K),
        spec_supported_rate(SAMPLE_RATE_96K),
        spec_supported_rate(SAMPLE_RATE_192K),
        !spec_supported_rate(44_100u32),
        MAX_SPA_POD_BYTES == 1_048_576usize,
        MAX_CHANNELS == 32u16,
        MAX_MMAP_PERIODS == 16u32,
{
}

} // verus!

fn main() {}
