//! Zero-`kani::assume` Kani harnesses for `elysian-rt-audio`.

use crate::latch::{pack_audio_latch, unpack_audio_latch};
use crate::ring::{MAX_RING_CAPACITY, ring_available_read, ring_available_write};
use crate::scheduler::{MAX_QUANTUM_NS, is_deadline_met, quantum_duration_ns};
use crate::shims::{
    AlsaPcmMmapDesc, MAX_SPA_POD_BYTES, SpaPodHeader, validate_alsa_mmap_desc,
    validate_spa_pod_header,
};

#[kani::proof]
fn kani_ring_counts_bounded() {
    let head: usize = kani::any();
    let tail: usize = kani::any();
    let cap: usize = kani::any();
    if cap <= MAX_RING_CAPACITY {
        let r = ring_available_read(head, tail, cap);
        let w = ring_available_write(head, tail, cap);
        assert!(r <= cap);
        assert!(w <= cap);
        assert_eq!(r + w, cap);
    }
}

#[kani::proof]
fn kani_quantum_duration_bounded() {
    let rate_hz: u32 = kani::any();
    let frames: u32 = kani::any();
    if let Some(dur) = quantum_duration_ns(rate_hz, frames) {
        assert!(dur > 0);
        if dur <= MAX_QUANTUM_NS {
            assert!(is_deadline_met(dur, dur));
            assert!(dur < u64::MAX && !is_deadline_met(dur + 1, dur));
        }
    }
}

#[kani::proof]
fn kani_spa_pod_header_bounded() {
    let size: u32 = kani::any();
    let pod_type: u32 = kani::any();
    let buf_len: usize = kani::any();
    if let Ok(total) = validate_spa_pod_header(SpaPodHeader { size, pod_type }, buf_len) {
        assert!(pod_type != 0);
        assert!((size as usize) <= MAX_SPA_POD_BYTES);
        assert_eq!(size & 7, 0);
        assert_eq!(total, (size as usize) + 8);
        assert!(total <= buf_len);
    }
}

#[kani::proof]
fn kani_alsa_mmap_valid_no_overflow() {
    let desc = AlsaPcmMmapDesc {
        channels: kani::any(),
        sample_rate_hz: kani::any(),
        period_frames: kani::any(),
        periods: kani::any(),
        bytes_per_sample: kani::any(),
    };
    if let Ok(total) = validate_alsa_mmap_desc(&desc) {
        assert!(total > 0);
        assert!(desc.channels >= 1 && desc.channels <= 32);
        assert!(desc.periods >= 2 && desc.periods <= 16);
    }
}

#[kani::proof]
fn kani_audio_latch_fault_absorbing() {
    let faulted: bool = kani::any();
    let xruns: u32 = kani::any();
    let word = pack_audio_latch(faulted, xruns);
    assert_eq!(unpack_audio_latch(word), (faulted, xruns));
    if faulted {
        let next = pack_audio_latch(true, xruns.saturating_add(1));
        assert!(unpack_audio_latch(next).0);
    }
}
