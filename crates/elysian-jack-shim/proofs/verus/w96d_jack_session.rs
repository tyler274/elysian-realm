// Standalone Verus formal model for Wave 96 Track 96D (DAB-1687):
// Bounded JACK1/JACK2 port/client/MIDI invariants and WirePlumber-class
// audio session gain/quantum bounds.

#[allow(unused_imports)]
use vstd::prelude::*;

verus! {

pub const JACK_MAX_CLIENTS: usize = 64usize;
pub const JACK_MAX_PORTS: usize = 256usize;
pub const JACK_MAX_CONNECTIONS: usize = 512usize;
pub const JACK_MAX_NAME_LEN: usize = 64usize;
pub const JACK_MAX_MIDI_EVENTS: usize = 256usize;
pub const JACK_MAX_MIDI_BYTES: usize = 16usize;
pub const MAX_AUDIO_ENDPOINTS: usize = 32usize;
pub const MAX_AUDIO_STREAMS: usize = 64usize;
pub const MAX_GAIN_BPS: u16 = 10_000u16;
pub const MIN_PINNED_QUANTUM: u32 = 32u32;
pub const MAX_PINNED_QUANTUM: u32 = 2_048u32;

pub fn validate_jack_name_len(len: usize) -> (ok: bool)
    ensures
        ok == (len > 0usize && len <= JACK_MAX_NAME_LEN),
{
    len > 0usize && len <= JACK_MAX_NAME_LEN
}

pub fn check_midi_bounds(nframes: u32, offset: u32, payload_len: usize) -> (ok: bool)
    ensures
        ok == (offset < nframes && payload_len > 0usize && payload_len <= JACK_MAX_MIDI_BYTES),
{
    offset < nframes && payload_len > 0usize && payload_len <= JACK_MAX_MIDI_BYTES
}

pub fn is_valid_gain_bps(gain_bps: u16) -> (ok: bool)
    ensures
        ok == (gain_bps <= MAX_GAIN_BPS),
{
    gain_bps <= MAX_GAIN_BPS
}

pub fn is_valid_pinned_quantum_range(quantum: u32) -> (ok: bool)
    ensures
        ok == (quantum >= MIN_PINNED_QUANTUM && quantum <= MAX_PINNED_QUANTUM),
{
    quantum >= MIN_PINNED_QUANTUM && quantum <= MAX_PINNED_QUANTUM
}

pub proof fn proof_constants_consistent()
    ensures
        JACK_MAX_CLIENTS == 64usize,
        JACK_MAX_PORTS == 256usize,
        JACK_MAX_CONNECTIONS == 512usize,
        JACK_MAX_NAME_LEN == 64usize,
        JACK_MAX_MIDI_EVENTS == 256usize,
        JACK_MAX_MIDI_BYTES == 16usize,
        MAX_AUDIO_ENDPOINTS == 32usize,
        MAX_AUDIO_STREAMS == 64usize,
        MAX_GAIN_BPS == 10_000u16,
        MIN_PINNED_QUANTUM == 32u32,
        MAX_PINNED_QUANTUM == 2_048u32,
{
}

} // verus!

fn main() {}
