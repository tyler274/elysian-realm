// Standalone Verus formal model for `elysian-hoyoverse-oracle` (`DAB-1861`).
// Proves strict anti-tamper / authentic M7.15 integrity policy, launcher
// profile bitmask completeness, Mode 1 subsystem bounds, and absorbing
// fault-latch preconditions before Mode 2 sandbox activation.

use vstd::prelude::*;

verus! {

pub const LAUNCHER_PROFILE_COUNT: u64 = 6;
pub const MAX_WAIT_OBJECTS: u64 = 64;
pub const MAX_VEH_DEPTH: u8 = 16;
pub const USER_VA_LIMIT_48: u64 = 0x0000_8000_0000_0000u64;
pub const MAX_HDR10_NITS: u32 = 10000;
pub const MIN_VRR_HZ: u32 = 24;
pub const MAX_VRR_HZ: u32 = 240;
pub const MAX_QUANTUM_US: u32 = 2000;
pub const MAX_DUALSENSE_REPORT_BYTES: u64 = 64;
pub const MAX_DUALSENSE_QUEUE: u64 = 64;

pub const ORACLE_FAULT_BIT: u64 = 0x8000_0000_0000_0000u64;
pub const ORACLE_INTEGRITY_OK_BIT: u64 = 0x4000_0000_0000_0000u64;
pub const ORACLE_MODE1_DONE_BIT: u64 = 0x2000_0000_0000_0000u64;
pub const ORACLE_MODE2_ARMED_BIT: u64 = 0x1000_0000_0000_0000u64;
pub const ORACLE_PROFILES_MASK: u64 = 0x0000_0000_0000_003Fu64;

pub open spec fn integrity_allowed_spec(
    lockdown_enabled: bool,
    authentic_proc: bool,
    authentic_sysfs: bool,
    authentic_uname: bool,
    bypass_requested: bool,
    spoof_requested: bool,
    patch_requested: bool,
    tamper_requested: bool,
) -> bool {
    !bypass_requested
        && !spoof_requested
        && !patch_requested
        && !tamper_requested
        && lockdown_enabled
        && authentic_proc
        && authentic_sysfs
        && authentic_uname
}

pub open spec fn can_accept_mode2_word_spec(word: u64) -> bool {
    (word & ORACLE_FAULT_BIT) == 0u64
        && (word & ORACLE_INTEGRITY_OK_BIT) != 0u64
        && (word & ORACLE_MODE1_DONE_BIT) != 0u64
        && (word & ORACLE_PROFILES_MASK) == ORACLE_PROFILES_MASK
}

pub open spec fn hdr_vrr_valid_spec(peak_nits: u32, vrr_min: u32, vrr_max: u32) -> bool {
    peak_nits <= MAX_HDR10_NITS
        && vrr_min >= MIN_VRR_HZ
        && vrr_max <= MAX_VRR_HZ
        && vrr_min <= vrr_max
}

pub open spec fn audio_quantum_ok_spec(quantum_us: u32, xruns: u32) -> bool {
    quantum_us <= MAX_QUANTUM_US && xruns == 0u32
}

pub proof fn lemma_any_tamper_denied(
    lockdown_enabled: bool,
    authentic_proc: bool,
    authentic_sysfs: bool,
    authentic_uname: bool,
    bypass_requested: bool,
    spoof_requested: bool,
    patch_requested: bool,
    tamper_requested: bool,
)
    requires
        bypass_requested || spoof_requested || patch_requested || tamper_requested,
    ensures
        !integrity_allowed_spec(
            lockdown_enabled,
            authentic_proc,
            authentic_sysfs,
            authentic_uname,
            bypass_requested,
            spoof_requested,
            patch_requested,
            tamper_requested,
        ),
{
}

pub proof fn lemma_inauthentic_env_denied(
    lockdown_enabled: bool,
    authentic_proc: bool,
    authentic_sysfs: bool,
    authentic_uname: bool,
    bypass_requested: bool,
    spoof_requested: bool,
    patch_requested: bool,
    tamper_requested: bool,
)
    requires
        !lockdown_enabled || !authentic_proc || !authentic_sysfs || !authentic_uname,
    ensures
        !integrity_allowed_spec(
            lockdown_enabled,
            authentic_proc,
            authentic_sysfs,
            authentic_uname,
            bypass_requested,
            spoof_requested,
            patch_requested,
            tamper_requested,
        ),
{
}

pub proof fn lemma_fault_bit_absorbing_blocks_mode2(word: u64)
    ensures
        !can_accept_mode2_word_spec(word | ORACLE_FAULT_BIT),
        ((word | ORACLE_FAULT_BIT) & ORACLE_FAULT_BIT) == ORACLE_FAULT_BIT,
{
    assert(((word | ORACLE_FAULT_BIT) & ORACLE_FAULT_BIT) == ORACLE_FAULT_BIT) by (bit_vector);
    assert(!can_accept_mode2_word_spec(word | ORACLE_FAULT_BIT));
}

pub proof fn lemma_missing_mode1_blocks_mode2(word: u64)
    requires
        (word & ORACLE_MODE1_DONE_BIT) == 0u64,
    ensures
        !can_accept_mode2_word_spec(word),
{
}

pub proof fn lemma_profiles_mask_covers_6_bits()
    ensures
        ORACLE_PROFILES_MASK == 0x3Fu64,
        LAUNCHER_PROFILE_COUNT == 6u64,
        (0x01u64 | 0x02u64 | 0x04u64 | 0x08u64 | 0x10u64 | 0x20u64) == ORACLE_PROFILES_MASK,
{
    assert((0x01u64 | 0x02u64 | 0x04u64 | 0x08u64 | 0x10u64 | 0x20u64) == ORACLE_PROFILES_MASK)
        by (bit_vector);
}

pub proof fn lemma_default_hdr_vrr_and_audio_within_bounds()
    ensures
        hdr_vrr_valid_spec(1000u32, 48u32, 144u32),
        audio_quantum_ok_spec(1333u32, 0u32),
        !audio_quantum_ok_spec(1333u32, 1u32),
{
}

pub fn check_can_accept_mode2_word(word: u64) -> (res: bool)
    ensures
        res == can_accept_mode2_word_spec(word),
{
    (word & ORACLE_FAULT_BIT) == 0u64
        && (word & ORACLE_INTEGRITY_OK_BIT) != 0u64
        && (word & ORACLE_MODE1_DONE_BIT) != 0u64
        && (word & ORACLE_PROFILES_MASK) == ORACLE_PROFILES_MASK
}

} // verus!

fn main() {}
