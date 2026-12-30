use vstd::prelude::*;

verus! {

// Mirrored constants verified by scripts/check-proof-drift.py via
// formal/proof-manifest.d/w97d-pipewire-oracle.toml (binding = "model-bound").
pub const LIBSPA_ABI_VERSION: u32 = 2;
pub const MAX_ABI_HANDLES: usize = 1024;
pub const ABI_PROP_MAX_ENTRIES: usize = 128;
pub const ABI_PROP_MAX_BYTES: usize = 4_096;

pub const MAX_JACK_ABI_CLIENTS: usize = 64;
pub const JACK_PORT_IS_INPUT: u32 = 1;
pub const JACK_PORT_IS_OUTPUT: u32 = 2;
pub const JACK_PORT_IS_PHYSICAL: u32 = 4;
pub const JACK_PORT_TYPE_MIDI: u32 = 16;

pub const PA_MAX_STREAMS: usize = 128;
pub const PA_MAX_SINKS: usize = 32;
pub const PA_MAX_SOURCES: usize = 32;
pub const PA_MAX_VOLUME: u32 = 0x0001_0000;
pub const PA_NATIVE_DESCRIPTOR_BYTES: usize = 20;
pub const PA_MAX_FRAME_BYTES: u32 = 16_777_216;
pub const PA_MAX_TAGSTRUCT_BYTES: usize = 4096;

pub const ALSA_MAX_FRAMES_PER_CALL: u32 = 48_000;
pub const ALSA_MAX_CTL_ELEMS: usize = 64;
pub const ALSA_CTL_MIN_VOLUME: u32 = 0;
pub const ALSA_CTL_MAX_VOLUME: u32 = 65_536;

pub const MAX_CLI_ARG_LEN: usize = 128;
pub const MAX_CLI_ARGS: usize = 16;

pub proof fn lemma_spa_struct_and_abi_bounds()
    ensures
        LIBSPA_ABI_VERSION == 2u32,
        MAX_ABI_HANDLES == 1024usize,
        ABI_PROP_MAX_ENTRIES == 128usize,
        ABI_PROP_MAX_BYTES == 4_096usize,
        MAX_JACK_ABI_CLIENTS == 64usize,
{
}

pub proof fn lemma_jack_port_flags_disjoint()
    ensures
        (JACK_PORT_IS_INPUT & JACK_PORT_IS_OUTPUT) == 0u32,
        (JACK_PORT_IS_INPUT & JACK_PORT_IS_PHYSICAL) == 0u32,
        (JACK_PORT_IS_OUTPUT & JACK_PORT_IS_PHYSICAL) == 0u32,
        ((JACK_PORT_IS_INPUT | JACK_PORT_IS_OUTPUT | JACK_PORT_IS_PHYSICAL) & JACK_PORT_TYPE_MIDI) == 0u32,
{
    assert((1u32 & 2u32) == 0u32) by (bit_vector);
    assert((1u32 & 4u32) == 0u32) by (bit_vector);
    assert((2u32 & 4u32) == 0u32) by (bit_vector);
    assert(((1u32 | 2u32 | 4u32) & 16u32) == 0u32) by (bit_vector);
}

pub proof fn lemma_pulse_alsa_cli_oracle_bounds()
    ensures
        PA_MAX_STREAMS == 128usize,
        PA_MAX_SINKS == 32usize,
        PA_MAX_SOURCES == 32usize,
        PA_MAX_VOLUME == 65_536u32,
        PA_NATIVE_DESCRIPTOR_BYTES == 20usize,
        PA_MAX_FRAME_BYTES == 16_777_216u32,
        PA_MAX_TAGSTRUCT_BYTES == 4096usize,
        ALSA_MAX_FRAMES_PER_CALL == 48_000u32,
        ALSA_MAX_CTL_ELEMS == 64usize,
        ALSA_CTL_MIN_VOLUME < ALSA_CTL_MAX_VOLUME,
        MAX_CLI_ARG_LEN == 128usize,
        MAX_CLI_ARGS == 16usize,
{
}

} // verus!

fn main() {}
