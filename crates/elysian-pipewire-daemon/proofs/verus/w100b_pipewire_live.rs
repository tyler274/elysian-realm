use vstd::prelude::*;

verus! {

pub const MAX_DMABUF_WIDTH: u32 = 7_680;
pub const MAX_DMABUF_HEIGHT: u32 = 4_320;
pub const MAX_DMABUF_PLANES: u8 = 4;
pub const MAX_DMABUF_BYTES: u64 = 134_217_728;
pub const MAX_V4L2_FPS: u16 = 240;

pub const MIDI2_MAX_UMP_WORDS: usize = 4;
pub const MAX_MIDI_GROUPS: u8 = 16;
pub const MAX_MIDI_ROUTES: usize = 64;
pub const BT_MIN_MTU_BYTES: u16 = 64;
pub const BT_MAX_MTU_BYTES: u16 = 1_024;
pub const BT_MAX_BITRATE_KBPS: u32 = 990;

pub const LOW_LATENCY_MIN_FRAMES: u32 = 32;
pub const LOW_LATENCY_MAX_FRAMES: u32 = 64;
pub const DAEMON_FAULT_BIT: u64 = 0x8000_0000_0000_0000;
pub const DAEMON_ACTIVE_BIT: u64 = 0x4000_0000_0000_0000;
pub const DAEMON_XRUN_MASK: u64 = 0xFFFF_FFFF;

pub open spec fn spec_pack_daemon_latch(faulted: bool, active: bool, xruns: u32) -> u64 {
    (if faulted { DAEMON_FAULT_BIT } else { 0u64 })
        | (if active { DAEMON_ACTIVE_BIT } else { 0u64 })
        | (xruns as u64)
}

pub open spec fn spec_ump_word_count(msg_type: u8) -> u8 {
    if msg_type <= 2u8 {
        1u8
    } else if msg_type == 3u8 || msg_type == 4u8 {
        2u8
    } else if msg_type == 5u8 || msg_type == 0xDu8 || msg_type == 0xFu8 {
        4u8
    } else {
        0u8
    }
}

pub proof fn lemma_daemon_latch_roundtrip_and_absorbing(
    faulted: bool,
    active: bool,
    xruns: u32,
)
    ensures
        ((spec_pack_daemon_latch(faulted, active, xruns) & DAEMON_FAULT_BIT) != 0u64) == faulted,
        ((spec_pack_daemon_latch(faulted, active, xruns) & DAEMON_ACTIVE_BIT) != 0u64) == active,
        (spec_pack_daemon_latch(faulted, active, xruns) & DAEMON_XRUN_MASK) == (xruns as u64),
        faulted ==> ((spec_pack_daemon_latch(true, false, xruns) & DAEMON_FAULT_BIT) != 0u64),
{
    let f: u64 = if faulted { DAEMON_FAULT_BIT } else { 0u64 };
    let a: u64 = if active { DAEMON_ACTIVE_BIT } else { 0u64 };
    assert((((f | a | (xruns as u64)) & 0x8000_0000_0000_0000u64) != 0u64) == (f != 0u64)) by (bit_vector)
        requires
            f == 0u64 || f == 0x8000_0000_0000_0000u64,
            a == 0u64 || a == 0x4000_0000_0000_0000u64,
            (xruns as u64) <= 0xFFFF_FFFFu64;
    assert((((f | a | (xruns as u64)) & 0x4000_0000_0000_0000u64) != 0u64) == (a != 0u64)) by (bit_vector)
        requires
            f == 0u64 || f == 0x8000_0000_0000_0000u64,
            a == 0u64 || a == 0x4000_0000_0000_0000u64,
            (xruns as u64) <= 0xFFFF_FFFFu64;
    assert(((f | a | (xruns as u64)) & 0xFFFF_FFFFu64) == (xruns as u64)) by (bit_vector)
        requires
            f == 0u64 || f == 0x8000_0000_0000_0000u64,
            a == 0u64 || a == 0x4000_0000_0000_0000u64,
            (xruns as u64) <= 0xFFFF_FFFFu64;
    assert(((0x8000_0000_0000_0000u64 | 0u64 | (xruns as u64)) & 0x8000_0000_0000_0000u64) != 0u64) by (bit_vector);
}

pub proof fn lemma_ump_and_quantum_bounds(msg_type: u8)
    ensures
        spec_ump_word_count(msg_type) <= 4u8,
        LOW_LATENCY_MIN_FRAMES == 32u32,
        LOW_LATENCY_MAX_FRAMES == 64u32,
        MAX_DMABUF_PLANES == 4u8,
        BT_MIN_MTU_BYTES < BT_MAX_MTU_BYTES,
{
}

} // verus!

fn main() {}
