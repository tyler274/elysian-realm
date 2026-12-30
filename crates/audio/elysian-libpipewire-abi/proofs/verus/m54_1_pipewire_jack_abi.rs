// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0
// Standalone Verus model for DAB-3456 (M54.1):
// `elysian-libpipewire-abi` and `elysian-libjack-abi` C-ABI bounds,
// zero-copy ring geometry, `spa_data`/`spa_chunk` span safety, and
// JACK buffer/sample-rate validation.

use vstd::prelude::*;

verus! {

pub const MAX_STREAM_PARAMS: usize = 64;
pub const MAX_STREAM_BUFFERS: usize = 32;
pub const MAX_SAMPLE_RATE_HZ: u32 = 384_000;
pub const MAX_STREAM_LISTENERS: usize = 16;
pub const MAX_THREAD_LOCK_DEPTH: u32 = 64;
pub const PW_MAX_MMAP_BYTES: usize = 67_108_864;
pub const JACK_MIN_BUFFER_SIZE: u32 = 16;
pub const JACK_MAX_BUFFER_SIZE: u32 = 8_192;
pub const JACK_MIN_SAMPLE_RATE: u32 = 8_000;
pub const JACK_MAX_SAMPLE_RATE: u32 = 384_000;

pub open spec fn spec_ring_valid(total_bytes: int, slot_count: int, slot_bytes: int) -> bool {
    1 <= slot_count
        && slot_count <= (MAX_STREAM_BUFFERS as int)
        && slot_bytes >= 1
        && total_bytes >= 1
        && total_bytes <= (PW_MAX_MMAP_BYTES as int)
        && slot_count * slot_bytes <= total_bytes
}

pub proof fn proof_ring_slot_in_bounds(
    total_bytes: int,
    slot_count: int,
    slot_bytes: int,
    slot_idx: int,
)
    requires
        spec_ring_valid(total_bytes, slot_count, slot_bytes),
        0 <= slot_idx && slot_idx < slot_count,
    ensures
        slot_idx * slot_bytes >= 0,
        (slot_idx + 1) * slot_bytes <= total_bytes,
{
    assert((slot_idx + 1) * slot_bytes <= slot_count * slot_bytes) by (nonlinear_arith)
        requires
            slot_idx + 1 <= slot_count,
            slot_bytes >= 1,
    ;
}

pub open spec fn spec_spa_span_valid(
    map_len: int,
    mapoffset: int,
    maxsize: int,
    offset: int,
    size: int,
    stride: int,
) -> bool {
    0 <= map_len
        && map_len <= (PW_MAX_MMAP_BYTES as int)
        && 0 <= mapoffset
        && 0 <= maxsize
        && mapoffset + maxsize <= map_len
        && 0 <= offset
        && 0 <= size
        && offset + size <= maxsize
        && stride >= 0
}

pub proof fn proof_spa_chunk_inside_map(
    map_len: int,
    mapoffset: int,
    maxsize: int,
    offset: int,
    size: int,
    stride: int,
)
    requires
        spec_spa_span_valid(map_len, mapoffset, maxsize, offset, size, stride),
    ensures
        mapoffset + offset >= 0,
        mapoffset + offset + size <= map_len,
{
}

pub proof fn proof_lock_depth_balanced(depth: int)
    requires
        0 <= depth && depth < (MAX_THREAD_LOCK_DEPTH as int),
    ensures
        depth + 1 <= (MAX_THREAD_LOCK_DEPTH as int),
        (depth + 1) - 1 == depth,
{
}

pub open spec fn spec_jack_sample_rate_valid(hz: int) -> bool {
    (JACK_MIN_SAMPLE_RATE as int) <= hz && hz <= (JACK_MAX_SAMPLE_RATE as int)
}

pub open spec fn spec_jack_buffer_size_bounds(nframes: int) -> bool {
    (JACK_MIN_BUFFER_SIZE as int) <= nframes && nframes <= (JACK_MAX_BUFFER_SIZE as int)
}

pub proof fn proof_m54_1_non_vacuous_witnesses()
    ensures
        spec_ring_valid(16_384, 4, 4_096),
        !spec_ring_valid(16_384, 33, 16),
        spec_spa_span_valid(8_192, 4_096, 4_096, 0, 1_024, 8),
        !spec_spa_span_valid(8_192, 4_096, 4_097, 0, 1_024, 8),
        !spec_spa_span_valid(8_192, 0, 4_096, 0, 1_024, -1),
        spec_jack_sample_rate_valid(48_000),
        !spec_jack_sample_rate_valid(1_000),
        spec_jack_buffer_size_bounds(256),
        !spec_jack_buffer_size_bounds(8),
{
}

} // verus!

fn main() {}
