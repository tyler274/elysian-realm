use vstd::prelude::*;

verus! {

// Mirrored constants verified by scripts/check-proof-drift.py via
// formal/proof-manifest.d/w97f-m38-perf.toml (binding = "model-bound").
pub const LIBSPA_ABI_VERSION: u32 = 2;
pub const MAX_ABI_HANDLES: usize = 1_024;
pub const ABI_PROP_MAX_ENTRIES: usize = 128;
pub const ABI_PROP_MAX_BYTES: usize = 4_096;
pub const ABI_INIT_BIT: u64 = 1;
pub const ABI_FAULT_BIT: u64 = 2;
pub const ABI_EPOCH_STEP: u64 = 4;

pub const JACK_PORT_IS_INPUT: u32 = 1;
pub const JACK_PORT_IS_OUTPUT: u32 = 2;
pub const JACK_PORT_IS_PHYSICAL: u32 = 4;
pub const JACK_PORT_TYPE_MIDI: u32 = 16;
pub const JACK_ABI_FAULT_BIT: u64 = 1;
pub const JACK_ABI_EPOCH_SHIFT: u32 = 1;
pub const MAX_JACK_ABI_CLIENTS: usize = 64;

pub const PULSE_FAULT_BIT: u64 = 1;
pub const PULSE_EPOCH_SHIFT: u32 = 1;
pub const PA_MAX_STREAMS: usize = 128;
pub const PA_MAX_SINKS: usize = 32;
pub const PA_MAX_SOURCES: usize = 32;
pub const PA_MAX_VOLUME: u32 = 0x0001_0000;

pub const ALSA_MAX_CTL_ELEMS: usize = 64;
pub const ALSA_CTL_MIN_VOLUME: u32 = 0;
pub const ALSA_CTL_MAX_VOLUME: u32 = 65_536;

pub open spec fn spec_pack_bit0_word(faulted: bool, epoch: u64) -> u64 {
    (epoch << 1u32) | (if faulted { 1u64 } else { 0u64 })
}

pub proof fn lemma_libpipewire_lifecycle_bits_disjoint()
    ensures
        (ABI_INIT_BIT & ABI_FAULT_BIT) == 0u64,
        (ABI_INIT_BIT & ABI_EPOCH_STEP) == 0u64,
        (ABI_FAULT_BIT & ABI_EPOCH_STEP) == 0u64,
        LIBSPA_ABI_VERSION == 2u32,
        MAX_ABI_HANDLES == 1_024usize,
        ABI_PROP_MAX_ENTRIES == 128usize,
        ABI_PROP_MAX_BYTES == 4_096usize,
{
    assert((1u64 & 2u64) == 0u64) by (bit_vector);
    assert((1u64 & 4u64) == 0u64) by (bit_vector);
    assert((2u64 & 4u64) == 0u64) by (bit_vector);
}

pub proof fn lemma_jack_port_flags_orthogonal()
    ensures
        (JACK_PORT_IS_INPUT & JACK_PORT_IS_OUTPUT) == 0u32,
        (JACK_PORT_IS_INPUT & JACK_PORT_IS_PHYSICAL) == 0u32,
        (JACK_PORT_IS_OUTPUT & JACK_PORT_IS_PHYSICAL) == 0u32,
        ((JACK_PORT_IS_INPUT | JACK_PORT_IS_OUTPUT | JACK_PORT_IS_PHYSICAL) & JACK_PORT_TYPE_MIDI) == 0u32,
        MAX_JACK_ABI_CLIENTS == 64usize,
{
    assert((1u32 & 2u32) == 0u32) by (bit_vector);
    assert((1u32 & 4u32) == 0u32) by (bit_vector);
    assert((2u32 & 4u32) == 0u32) by (bit_vector);
    assert(((1u32 | 2u32 | 4u32) & 16u32) == 0u32) by (bit_vector);
}

pub proof fn lemma_jack_and_pulse_latch_roundtrip_absorbing(
    faulted: bool,
    epoch: u64,
    other: u64,
)
    requires
        epoch <= 0x7FFF_FFFF_FFFF_FFFFu64,
    ensures
        ((spec_pack_bit0_word(faulted, epoch) & JACK_ABI_FAULT_BIT) != 0) == faulted,
        (spec_pack_bit0_word(faulted, epoch) >> JACK_ABI_EPOCH_SHIFT) == epoch,
        ((spec_pack_bit0_word(true, epoch) | other) & PULSE_FAULT_BIT) != 0,
        (spec_pack_bit0_word(faulted, epoch) >> PULSE_EPOCH_SHIFT) == epoch,
{
    assert((((epoch << 1u32) | (if faulted { 1u64 } else { 0u64 })) & 1u64 != 0) == faulted)
        by (bit_vector)
        requires epoch <= 0x7FFF_FFFF_FFFF_FFFFu64;
    assert((((epoch << 1u32) | (if faulted { 1u64 } else { 0u64 })) >> 1u32) == epoch)
        by (bit_vector)
        requires epoch <= 0x7FFF_FFFF_FFFF_FFFFu64;
    assert(((((epoch << 1u32) | 1u64) | other) & 1u64) != 0) by (bit_vector);
}

pub proof fn lemma_pulse_alsa_volume_parity_and_limits()
    ensures
        PA_MAX_VOLUME == ALSA_CTL_MAX_VOLUME,
        ALSA_CTL_MIN_VOLUME < ALSA_CTL_MAX_VOLUME,
        ALSA_MAX_CTL_ELEMS == 64usize,
        PA_MAX_STREAMS == 128usize,
        PA_MAX_SINKS == 32usize,
        PA_MAX_SOURCES == 32usize,
{
}

fn main() {}

} // verus!
