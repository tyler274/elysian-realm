//! Unbounded Verus formal invariants for Wave 80F (`DAB-1480`, `M28.6`):
//! - Fail-closed host-storage denylist disjointness from opt-in allowlist
//! - Protected host storage backing roles (`rpool`, `agents`, `boot`, `recovery`) always denied
//! - GPU VFIO (`10de:2684`, `10de:22ba`) requires explicit opt-in and safe restore trap
//! - Monotonic non-regression for readiness baselines (no overflow, no regressions)
//! - Single-word packed `AtomicCutoverLatch` `(state: 0..=4, epoch: 3..=63)` roundtrip

use vstd::prelude::*;

verus! {

pub spec const DENY_SAMSUNG_980_PRO_VENDOR: u16 = 0x144du16;
pub spec const DENY_SAMSUNG_980_PRO_DEVICE: u16 = 0xa80au16;
pub spec const DENY_SAMSUNG_990_PRO_VENDOR: u16 = 0x144du16;
pub spec const DENY_SAMSUNG_990_PRO_DEVICE: u16 = 0xa80cu16;

pub spec const OPTIN_RTL9210_VENDOR: u16 = 0x0bdau16;
pub spec const OPTIN_RTL9210_DEVICE: u16 = 0x9210u16;
pub spec const OPTIN_SCARLETT_VENDOR: u16 = 0x1235u16;
pub spec const OPTIN_SCARLETT_DEVICE: u16 = 0x821au16;
pub spec const OPTIN_USB_AUDIO_ALT_VENDOR: u16 = 0x2972u16;
pub spec const OPTIN_USB_AUDIO_ALT_DEVICE: u16 = 0x0047u16;
pub spec const OPTIN_WEBCAM_VENDOR: u16 = 0x328fu16;
pub spec const OPTIN_WEBCAM_DEVICE: u16 = 0x00e2u16;
pub spec const OPTIN_UPS_VENDOR: u16 = 0x0764u16;
pub spec const OPTIN_UPS_DEVICE: u16 = 0x0601u16;
pub spec const OPTIN_WIFI_BT_VENDOR: u16 = 0x0e8du16;
pub spec const OPTIN_WIFI_BT_DEVICE: u16 = 0x0717u16;
pub spec const OPTIN_HID_MOUSE_VENDOR: u16 = 0x093au16;
pub spec const OPTIN_HID_MOUSE_DEVICE: u16 = 0x2533u16;
pub spec const OPTIN_HID_KBD_VENDOR: u16 = 0x3434u16;
pub spec const OPTIN_HID_KBD_DEVICE: u16 = 0x0b60u16;
pub spec const OPTIN_RTX4090_VENDOR: u16 = 0x10deu16;
pub spec const OPTIN_RTX4090_DEVICE: u16 = 0x2684u16;
pub spec const OPTIN_RTX4090_AUDIO_VENDOR: u16 = 0x10deu16;
pub spec const OPTIN_RTX4090_AUDIO_DEVICE: u16 = 0x22bau16;

pub spec const STATE_MASK: u64 = 0x7u64;
pub spec const EPOCH_SHIFT: u64 = 3u64;
pub spec const MAX_EPOCH: u64 = 0x1FFF_FFFF_FFFF_FFFFu64;

pub open spec fn is_denied_id(vendor: u16, device: u16) -> bool {
    (vendor == DENY_SAMSUNG_980_PRO_VENDOR && device == DENY_SAMSUNG_980_PRO_DEVICE)
        || (vendor == DENY_SAMSUNG_990_PRO_VENDOR && device == DENY_SAMSUNG_990_PRO_DEVICE)
}

pub open spec fn is_gpu_id(vendor: u16, device: u16) -> bool {
    (vendor == OPTIN_RTX4090_VENDOR && device == OPTIN_RTX4090_DEVICE)
        || (vendor == OPTIN_RTX4090_AUDIO_VENDOR && device == OPTIN_RTX4090_AUDIO_DEVICE)
}

pub open spec fn is_allowlisted_id(vendor: u16, device: u16) -> bool {
    !is_denied_id(vendor, device)
        && ((vendor == OPTIN_RTL9210_VENDOR && device == OPTIN_RTL9210_DEVICE)
            || (vendor == OPTIN_SCARLETT_VENDOR && device == OPTIN_SCARLETT_DEVICE)
            || (vendor == OPTIN_USB_AUDIO_ALT_VENDOR && device == OPTIN_USB_AUDIO_ALT_DEVICE)
            || (vendor == OPTIN_WEBCAM_VENDOR && device == OPTIN_WEBCAM_DEVICE)
            || (vendor == OPTIN_UPS_VENDOR && device == OPTIN_UPS_DEVICE)
            || (vendor == OPTIN_WIFI_BT_VENDOR && device == OPTIN_WIFI_BT_DEVICE)
            || (vendor == OPTIN_HID_MOUSE_VENDOR && device == OPTIN_HID_MOUSE_DEVICE)
            || (vendor == OPTIN_HID_KBD_VENDOR && device == OPTIN_HID_KBD_DEVICE)
            || is_gpu_id(vendor, device))
}

pub open spec fn candidate_admitted(
    vendor: u16,
    device: u16,
    protected_backing: bool,
    host_storage_class: bool,
    bdf_matches_host: bool,
    group_contaminated: bool,
    opt_in: bool,
    has_restore_trap: bool,
) -> bool {
    !is_denied_id(vendor, device)
        && !protected_backing
        && !host_storage_class
        && !bdf_matches_host
        && !group_contaminated
        && opt_in
        && is_allowlisted_id(vendor, device)
        && (!is_gpu_id(vendor, device) || has_restore_trap)
}

pub proof fn proof_denylist_disjoint_from_allowlist(vendor: u16, device: u16)
    ensures
        is_denied_id(vendor, device) ==> !is_allowlisted_id(vendor, device),
        !is_allowlisted_id(DENY_SAMSUNG_980_PRO_VENDOR, DENY_SAMSUNG_980_PRO_DEVICE),
        !is_allowlisted_id(DENY_SAMSUNG_990_PRO_VENDOR, DENY_SAMSUNG_990_PRO_DEVICE),
{
}

pub proof fn proof_protected_storage_never_admitted(
    vendor: u16,
    device: u16,
    protected_backing: bool,
    host_storage_class: bool,
    bdf_matches_host: bool,
    group_contaminated: bool,
    opt_in: bool,
    has_restore_trap: bool,
)
    requires
        is_denied_id(vendor, device)
            || protected_backing
            || host_storage_class
            || bdf_matches_host
            || group_contaminated,
    ensures
        !candidate_admitted(
            vendor,
            device,
            protected_backing,
            host_storage_class,
            bdf_matches_host,
            group_contaminated,
            opt_in,
            has_restore_trap,
        ),
{
}

pub proof fn proof_gpu_vfio_requires_restore_trap_and_opt_in(
    vendor: u16,
    device: u16,
    protected_backing: bool,
    host_storage_class: bool,
    bdf_matches_host: bool,
    group_contaminated: bool,
    opt_in: bool,
    has_restore_trap: bool,
)
    requires
        is_gpu_id(vendor, device),
        !opt_in || !has_restore_trap,
    ensures
        !candidate_admitted(
            vendor,
            device,
            protected_backing,
            host_storage_class,
            bdf_matches_host,
            group_contaminated,
            opt_in,
            has_restore_trap,
        ),
{
}

pub open spec fn ratchet_ok(
    b_real: int,
    b_stub: int,
    b_bm: int,
    c_real: int,
    c_stub: int,
    c_bm: int,
) -> bool {
    b_real >= 0 && b_stub >= 0 && b_bm >= 0
        && c_real >= b_real
        && c_stub >= b_stub
        && c_bm >= 0 && c_bm <= b_bm
        && (c_real + c_stub + c_bm) >= (b_real + b_stub + b_bm)
}

pub proof fn proof_ratchet_transitive(
    a_real: int, a_stub: int, a_bm: int,
    b_real: int, b_stub: int, b_bm: int,
    c_real: int, c_stub: int, c_bm: int,
)
    requires
        ratchet_ok(a_real, a_stub, a_bm, b_real, b_stub, b_bm),
        ratchet_ok(b_real, b_stub, b_bm, c_real, c_stub, c_bm),
    ensures
        ratchet_ok(a_real, a_stub, a_bm, c_real, c_stub, c_bm),
{
}

pub open spec fn pack_restore_word(state: u8, epoch: u64) -> u64 {
    ((epoch & MAX_EPOCH) << EPOCH_SHIFT) | ((state as u64) & STATE_MASK)
}

pub proof fn proof_restore_word_roundtrip(state: u8, epoch: u64)
    requires
        state <= 4u8,
        epoch <= MAX_EPOCH,
    ensures
        (pack_restore_word(state, epoch) & STATE_MASK) == (state as u64),
        (pack_restore_word(state, epoch) >> EPOCH_SHIFT) == epoch,
{
    let s = state as u64;
    let w = ((epoch & 0x1FFF_FFFF_FFFF_FFFFu64) << 3u64) | (s & 0x7u64);
    assert(w == pack_restore_word(state, epoch));
    assert((w & 0x7u64) == s) by(bit_vector)
        requires
            s <= 4u64,
            epoch <= 0x1FFF_FFFF_FFFF_FFFFu64,
            w == (((epoch & 0x1FFF_FFFF_FFFF_FFFFu64) << 3u64) | (s & 0x7u64));
    assert((w >> 3u64) == epoch) by(bit_vector)
        requires
            s <= 4u64,
            epoch <= 0x1FFF_FFFF_FFFF_FFFFu64,
            w == (((epoch & 0x1FFF_FFFF_FFFF_FFFFu64) << 3u64) | (s & 0x7u64));
}

pub proof fn proof_non_vacuous_witnesses()
    ensures
        candidate_admitted(OPTIN_SCARLETT_VENDOR, OPTIN_SCARLETT_DEVICE, false, false, false, false, true, false),
        candidate_admitted(OPTIN_RTX4090_VENDOR, OPTIN_RTX4090_DEVICE, false, false, false, false, true, true),
        !candidate_admitted(OPTIN_RTX4090_VENDOR, OPTIN_RTX4090_DEVICE, false, false, false, false, true, false),
        !candidate_admitted(DENY_SAMSUNG_980_PRO_VENDOR, DENY_SAMSUNG_980_PRO_DEVICE, false, false, false, false, true, true),
        !candidate_admitted(OPTIN_RTL9210_VENDOR, OPTIN_RTL9210_DEVICE, true, false, false, false, true, false),
        ratchet_ok(0, 8, 6, 1, 8, 5),
{
}

fn main() {}

} // verus!
