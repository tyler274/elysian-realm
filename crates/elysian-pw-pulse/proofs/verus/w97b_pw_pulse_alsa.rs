// Standalone Verus specification for Wave 97 Track 97B (DAB-1695, M38.2).
// Models PulseAudio native framing bounds, absorbing pulse latch, bounded
// stream/sink/source tables, and ALSA PCM/CTL safety invariants.

#[allow(unused_imports)]
use vstd::prelude::*;

verus! {

pub const PA_NATIVE_DESCRIPTOR_BYTES: u64 = 20;
pub const PA_MAX_FRAME_BYTES: u64 = 16 * 1024 * 1024;
pub const PA_MAX_TAGSTRUCT_BYTES: u64 = 4096;
pub const PA_MAX_STREAMS: u64 = 128;
pub const PA_MAX_SINKS: u64 = 32;
pub const PA_MAX_SOURCES: u64 = 32;
pub const PA_MAX_VOLUME: u64 = 65536;
pub const PULSE_FAULT_BIT: u64 = 1;
pub const PULSE_EPOCH_SHIFT: u64 = 1;
pub const PULSE_MAX_EPOCH: u64 = 9223372036854775807;
pub const ALSA_MAX_FRAMES_PER_CALL: u64 = 48000;
pub const ALSA_MAX_CTL_ELEMS: u64 = 64;
pub const ALSA_CTL_MAX_VOLUME: u64 = 65536;

pub open spec fn valid_frame_len(len: u64) -> bool {
    len >= 1 && len <= PA_MAX_FRAME_BYTES
}

pub open spec fn pack_pulse_latch_spec(epoch: u64, faulted: bool) -> u64 {
    let clamped = if epoch > PULSE_MAX_EPOCH { PULSE_MAX_EPOCH } else { epoch };
    (clamped << 1u64) | (if faulted { 1u64 } else { 0u64 })
}

pub open spec fn unpack_epoch_spec(raw: u64) -> u64 {
    raw >> 1u64
}

pub open spec fn unpack_fault_spec(raw: u64) -> bool {
    (raw & PULSE_FAULT_BIT) != 0
}

pub open spec fn can_insert(count: u64, limit: u64) -> bool {
    count < limit
}

pub open spec fn valid_volume(vol: u64, max_vol: u64) -> bool {
    vol <= max_vol
}

pub open spec fn queued_frames_spec(ring: u64, appl: u64, hw: u64) -> int {
    if appl >= hw { appl - hw } else { ring - hw + appl }
}

pub open spec fn pcm_transition_allowed_spec(from_state: u8, to_state: u8) -> bool {
    if to_state == 7u8 {
        true
    } else if from_state == 7u8 {
        false
    } else {
        (from_state == 0u8 && to_state == 1u8)
            || (from_state == 1u8 && (to_state == 1u8 || to_state == 2u8))
            || (from_state == 2u8 && (to_state == 2u8 || to_state == 3u8))
            || (from_state == 3u8 && (to_state == 4u8 || to_state == 5u8 || to_state == 6u8))
            || (from_state == 4u8 && to_state == 2u8)
            || (from_state == 5u8 && to_state == 2u8)
            || (from_state == 6u8 && (to_state == 3u8 || to_state == 4u8))
    }
}

pub proof fn lemma_frame_len_bounded(len: u64)
    requires
        valid_frame_len(len),
    ensures
        len >= 1 && len <= PA_MAX_FRAME_BYTES,
        PA_NATIVE_DESCRIPTOR_BYTES == 20,
{
}

pub proof fn lemma_pulse_latch_roundtrip(epoch: u64, faulted: bool)
    requires
        epoch <= PULSE_MAX_EPOCH,
    ensures
        unpack_epoch_spec(pack_pulse_latch_spec(epoch, faulted)) == epoch,
        unpack_fault_spec(pack_pulse_latch_spec(epoch, faulted)) == faulted,
{
    let f: u64 = if faulted { 1u64 } else { 0u64 };
    assert(((epoch << 1u64) | f) >> 1u64 == epoch) by (bit_vector)
        requires
            epoch <= 9223372036854775807u64,
            f == 0u64 || f == 1u64;
    assert((((epoch << 1u64) | f) & 1u64) == f) by (bit_vector)
        requires
            f == 0u64 || f == 1u64;
}

pub proof fn lemma_pulse_latch_fault_absorbing(raw: u64)
    ensures
        unpack_fault_spec(raw | PULSE_FAULT_BIT),
        unpack_epoch_spec(raw | PULSE_FAULT_BIT) == unpack_epoch_spec(raw),
{
    assert(((raw | 1u64) & 1u64) == 1u64) by (bit_vector);
    assert((raw | 1u64) >> 1u64 == raw >> 1u64) by (bit_vector);
}

pub proof fn lemma_tables_bounded(streams: u64, sinks: u64, sources: u64, ctls: u64)
    requires
        can_insert(streams, PA_MAX_STREAMS),
        can_insert(sinks, PA_MAX_SINKS),
        can_insert(sources, PA_MAX_SOURCES),
        can_insert(ctls, ALSA_MAX_CTL_ELEMS),
    ensures
        streams + 1 <= PA_MAX_STREAMS,
        sinks + 1 <= PA_MAX_SINKS,
        sources + 1 <= PA_MAX_SOURCES,
        ctls + 1 <= ALSA_MAX_CTL_ELEMS,
{
}

pub proof fn lemma_volume_bounded(vol: u64)
    requires
        valid_volume(vol, PA_MAX_VOLUME),
    ensures
        valid_volume(vol, ALSA_CTL_MAX_VOLUME),
        vol <= 65536,
{
}

pub proof fn lemma_alsa_queued_frames_lt_ring(ring: u64, appl: u64, hw: u64)
    requires
        ring >= 1 && ring <= ALSA_MAX_FRAMES_PER_CALL,
        appl < ring,
        hw < ring,
    ensures
        queued_frames_spec(ring, appl, hw) < ring,
{
}

pub proof fn lemma_closed_pcm_state_terminal(to_state: u8)
    ensures
        pcm_transition_allowed_spec(7u8, to_state) == (to_state == 7u8),
{
}

pub proof fn lemma_tagstruct_cap()
    ensures
        PA_MAX_TAGSTRUCT_BYTES == 4096,
        PULSE_EPOCH_SHIFT == 1,
{
}

} // verus!

fn main() {}
