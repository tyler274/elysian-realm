// Standalone Verus model for Wave 96 Track 96E (`DAB-1688`, `DAB-1213`):
// Purple-Team security audit invariants across merged M37 Tracks 96A-96C.

use vstd::prelude::*;

verus! {

pub const PW_HEADER_BYTES: usize = 16;
pub const MAX_MSG_BYTES: u32 = 1_048_576;
pub const MAX_FDS_PER_MSG: u32 = 16;
pub const MAX_POD_DEPTH: usize = 16;
pub const MAX_POD_BYTES: usize = 65_536;
pub const POD_ALIGN: usize = 8;
pub const MAX_PROXIES: usize = 256;
pub const SND_PCM_SYNC_PTR_SIZE: usize = 136;
pub const ALSA_MMAP_MAX_CHANNELS: u16 = 32;
pub const ALSA_MMAP_MAX_SAMPLE_BYTES: u16 = 8;
pub const ALSA_MMAP_MAX_BUFFER_FRAMES: u64 = 1_048_576;
pub const MAX_GRAPH_NODES: usize = 128;
pub const MAX_GRAPH_EDGES: usize = 512;
pub const MIN_RESAMPLER_TAPS: u16 = 4;
pub const MAX_RESAMPLER_TAPS: u16 = 64;
pub const RATIO_MIN_Q16: i64 = 62_260;
pub const RATIO_MAX_Q16: i64 = 68_812;

pub proof fn lemma_m37_wire_and_budget_constants()
    ensures
        PW_HEADER_BYTES == 16usize,
        MAX_MSG_BYTES == 1_048_576u32,
        MAX_FDS_PER_MSG == 16u32,
        MAX_POD_DEPTH == 16usize,
        MAX_POD_BYTES == 65_536usize,
        POD_ALIGN == 8usize,
        MAX_PROXIES == 256usize,
        SND_PCM_SYNC_PTR_SIZE == 136usize,
{
}

pub proof fn lemma_fd_and_proxy_bounds(existing_fds: usize, fd: i32, id: u32, proxies: usize)
    requires
        existing_fds < MAX_FDS_PER_MSG as usize,
        fd >= 0i32,
        id > 0u32,
        proxies < MAX_PROXIES,
    ensures
        existing_fds + 1 <= MAX_FDS_PER_MSG as usize,
        id != 0u32,
        proxies + 1 <= MAX_PROXIES,
{
}

pub proof fn lemma_alsa_ptr_wrap_safe(ptr: u64, delta: u64, boundary: u64)
    requires
        boundary > 0u64,
        boundary <= 9_223_372_036_854_775_807u64,
        ptr < boundary,
        delta < boundary,
    ensures
        ({
            let rem = boundary - ptr;
            if delta < rem { ptr + delta } else { delta - rem }
        }) < boundary,
{
}

pub proof fn lemma_alsa_frame_bytes_bounded(channels: u16, sample_bytes: u16)
    requires
        channels >= 1u16 && channels <= ALSA_MMAP_MAX_CHANNELS,
        sample_bytes >= 1u16 && sample_bytes <= ALSA_MMAP_MAX_SAMPLE_BYTES,
    ensures
        (channels as u64) * (sample_bytes as u64) <= 256u64,
{
    assert((channels as u64) * (sample_bytes as u64) <= 256u64) by (nonlinear_arith)
        requires
            channels <= ALSA_MMAP_MAX_CHANNELS,
            sample_bytes <= ALSA_MMAP_MAX_SAMPLE_BYTES;
}

pub proof fn lemma_dsp_ratio_and_taps_bounded(taps: u16, ratio_q16: i64)
    requires
        taps >= MIN_RESAMPLER_TAPS && taps <= MAX_RESAMPLER_TAPS,
        (taps & 1u16) == 0u16,
        ratio_q16 >= RATIO_MIN_Q16 && ratio_q16 <= RATIO_MAX_Q16,
    ensures
        taps <= 64u16,
        ratio_q16 >= 62_260i64 && ratio_q16 <= 68_812i64,
{
}

pub proof fn lemma_fault_latch_absorbing(word: u64)
    ensures
        ((word | 0x8000_0000_0000_0000u64) & 0x8000_0000_0000_0000u64) == 0x8000_0000_0000_0000u64,
{
    assert(((word | 0x8000_0000_0000_0000u64) & 0x8000_0000_0000_0000u64) == 0x8000_0000_0000_0000u64) by (bit_vector);
}

fn main() {}

} // verus!
