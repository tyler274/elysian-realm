use vstd::prelude::*;

verus! {

// Mirrored constants verified by scripts/check-proof-drift.py via
// formal/proof-manifest.d/w98d-win-io-haptics.toml (binding = "model-bound").
pub const IO_FAULT_BIT: u64 = 1;
pub const IO_EPOCH_SHIFT: u32 = 1;
pub const MAX_IO_EPOCH: u64 = 9_223_372_036_854_775_807;

pub const MAX_DS_BATCH_REQUESTS: usize = 64;
pub const MAX_DS_READ_BYTES: u64 = 67_108_864;
pub const DS_ALIGN_BYTES: u64 = 4_096;

pub const WASAPI_MAX_CHANNELS: u8 = 8;
pub const DUALSENSE_HAPTIC_CHANNELS: u8 = 4;
pub const AUDIO_MAX_QUANTUM_NS: u64 = 2_000_000;
pub const AUDIO_RATE_48K: u32 = 48_000;
pub const AUDIO_RATE_96K: u32 = 96_000;
pub const AUDIO_RATE_192K: u32 = 192_000;
pub const HAPTIC_MAX_GAIN_PERMILLE: u16 = 1_000;

pub const HID_REPORT_USB_MAX_BYTES: usize = 64;
pub const HID_REPORT_BT_MAX_BYTES: usize = 78;
pub const MAX_TRIGGER_MODE: u8 = 3;

pub const WAYLAND_MAX_TITLE_BYTES: usize = 128;
pub const PORTAL_MAX_FILTERS: usize = 16;
pub const PORTAL_MAX_FILTER_BYTES: usize = 64;

pub open spec fn spec_pack_io_latch(faulted: bool, epoch: u64) -> u64 {
    (epoch << IO_EPOCH_SHIFT) | (if faulted { IO_FAULT_BIT } else { 0u64 })
}

// 0 = error, 1 = DmabufNvmeP2p, 2 = IoUringFallback.
pub open spec fn spec_select_storage_route(
    has_p2p: bool,
    has_iouring: bool,
    denylisted: bool,
) -> u8 {
    if denylisted {
        0u8
    } else if has_p2p {
        1u8
    } else if has_iouring {
        2u8
    } else {
        0u8
    }
}

pub open spec fn spec_quantum_ns(rate_hz: nat, frames: nat) -> nat
    recommends rate_hz > 0,
{
    (frames * 1_000_000_000nat) / rate_hz
}

pub proof fn lemma_io_latch_roundtrip_and_absorbing(faulted: bool, epoch: u64, other: u64)
    requires
        epoch <= MAX_IO_EPOCH,
    ensures
        ((spec_pack_io_latch(faulted, epoch) & IO_FAULT_BIT) != 0) == faulted,
        (spec_pack_io_latch(faulted, epoch) >> IO_EPOCH_SHIFT) == epoch,
        ((spec_pack_io_latch(true, epoch) | other) & IO_FAULT_BIT) != 0,
{
    assert((((epoch << 1u32) | (if faulted { 1u64 } else { 0u64 })) & 1u64 != 0) == faulted)
        by (bit_vector)
        requires epoch <= 9_223_372_036_854_775_807u64;
    assert((((epoch << 1u32) | (if faulted { 1u64 } else { 0u64 })) >> 1u32) == epoch)
        by (bit_vector)
        requires epoch <= 9_223_372_036_854_775_807u64;
    assert(((((epoch << 1u32) | 1u64) | other) & 1u64) != 0) by (bit_vector);
}

pub proof fn lemma_directstorage_denylist_and_fallback(
    has_p2p: bool,
    has_iouring: bool,
    denylisted: bool,
)
    ensures
        denylisted ==> spec_select_storage_route(has_p2p, has_iouring, denylisted) == 0u8,
        (!denylisted && has_p2p) ==> spec_select_storage_route(has_p2p, has_iouring, denylisted) == 1u8,
        (!denylisted && !has_p2p && has_iouring) ==> spec_select_storage_route(has_p2p, has_iouring, denylisted) == 2u8,
        (!has_p2p && !has_iouring) ==> spec_select_storage_route(has_p2p, has_iouring, denylisted) == 0u8,
        MAX_DS_BATCH_REQUESTS == 64usize,
        MAX_DS_READ_BYTES == 67_108_864u64,
        DS_ALIGN_BYTES == 4_096u64,
{
}

pub proof fn lemma_wasapi_quanta_and_dualsense_bounds()
    ensures
        spec_quantum_ns(AUDIO_RATE_48K as nat, 96nat) == (AUDIO_MAX_QUANTUM_NS as nat),
        spec_quantum_ns(AUDIO_RATE_96K as nat, 192nat) == (AUDIO_MAX_QUANTUM_NS as nat),
        spec_quantum_ns(AUDIO_RATE_192K as nat, 384nat) == (AUDIO_MAX_QUANTUM_NS as nat),
        DUALSENSE_HAPTIC_CHANNELS <= WASAPI_MAX_CHANNELS,
        HAPTIC_MAX_GAIN_PERMILLE == 1_000u16,
{
}

pub proof fn lemma_hid_and_portal_bounds(raw: u8, cap: u8, mode: u8, title: usize, filters: usize)
    requires
        mode <= MAX_TRIGGER_MODE,
        title <= WAYLAND_MAX_TITLE_BYTES,
        filters <= PORTAL_MAX_FILTERS,
    ensures
        (if raw > cap { cap } else { raw }) <= cap,
        HID_REPORT_USB_MAX_BYTES < HID_REPORT_BT_MAX_BYTES,
        mode <= 3u8,
        title <= 128usize,
        filters <= 16usize,
        PORTAL_MAX_FILTER_BYTES == 64usize,
{
}

fn main() {}

} // verus!
