//! Standalone Verus proof suite for `M47.5` (`DAB-2005`):
//! `elysian-systemd-cli` and `elysian-systemd-nss-pam`.

use vstd::prelude::*;

verus! {

pub const MAX_CLI_ARGS: usize = 256;
pub const MAX_CLI_ARG_LEN: usize = 4_096;
pub const MAX_VARLINK_MSG_BYTES: usize = 16_384;
pub const MAX_NSS_ACCOUNTS: usize = 512;
pub const MAX_GROUP_MEMBERS: usize = 64;
pub const MAX_PAM_HANDLES: usize = 256;
pub const MAX_NSS_FIELD_BYTES: usize = 255;
pub const DYNAMIC_UID_MIN: u32 = 61_184;
pub const DYNAMIC_UID_MAX: u32 = 65_519;
pub const CLI_FAULT_BIT: u64 = 0x8000_0000_0000_0000u64;
pub const CLI_EPOCH_SHIFT: u64 = 32;
pub const CLI_EPOCH_MASK: u64 = 0x7FFF_FFFFu64;
pub const CLI_ACTIVE_MASK: u64 = 0xFFFF_FFFFu64;
pub const NSS_PAM_FAULT_BIT: u64 = 0x8000_0000_0000_0000u64;
pub const NSS_PAM_SESSIONS_MASK: u64 = 0xFFFF_FFFFu64;
pub const NSS_STATUS_TRYAGAIN: i32 = -2;
pub const NSS_STATUS_UNAVAIL: i32 = -1;
pub const NSS_STATUS_NOTFOUND: i32 = 0;
pub const NSS_STATUS_SUCCESS: i32 = 1;
pub const PAM_SUCCESS: i32 = 0;
pub const PAM_SESSION_ERR: i32 = 14;
pub const PAM_IGNORE: i32 = 25;

pub open spec fn spec_pack_cli(faulted: bool, epoch: u32, active: u32) -> u64 {
    let f = if faulted { CLI_FAULT_BIT } else { 0u64 };
    let e = (((epoch as u64) & CLI_EPOCH_MASK) << CLI_EPOCH_SHIFT);
    let a = (active as u64) & CLI_ACTIVE_MASK;
    f | e | a
}

pub open spec fn spec_is_safe_field_byte(b: u8) -> bool {
    b >= 0x20u8 && b != 0x7fu8 && b != 0x3au8
}

pub open spec fn spec_is_canonical_exit(code: i32) -> bool {
    code >= 0 && code <= 5
}

pub open spec fn spec_pack_nss_pam(faulted: bool, sessions: u32) -> u64 {
    let f = if faulted { NSS_PAM_FAULT_BIT } else { 0u64 };
    f | ((sessions as u64) & NSS_PAM_SESSIONS_MASK)
}

proof fn lemma_cli_latch_roundtrip(faulted: bool, epoch: u32, active: u32)
    requires
        epoch <= CLI_EPOCH_MASK,
    ensures
        ((spec_pack_cli(faulted, epoch, active) & CLI_FAULT_BIT) != 0u64) == faulted,
        ((spec_pack_cli(faulted, epoch, active) >> CLI_EPOCH_SHIFT) & CLI_EPOCH_MASK) == (epoch as u64),
        (spec_pack_cli(faulted, epoch, active) & CLI_ACTIVE_MASK) == (active as u64),
{
    assert(((spec_pack_cli(faulted, epoch, active) & CLI_FAULT_BIT) != 0u64) == faulted)
        by (bit_vector)
        requires epoch <= 0x7FFF_FFFFu32;
    assert(((spec_pack_cli(faulted, epoch, active) >> 32u64) & 0x7FFF_FFFFu64) == (epoch as u64))
        by (bit_vector)
        requires epoch <= 0x7FFF_FFFFu32;
    assert((spec_pack_cli(faulted, epoch, active) & 0xFFFF_FFFFu64) == (active as u64))
        by (bit_vector);
}

proof fn lemma_cli_fault_absorbs(w: u64)
    ensures
        ((w | CLI_FAULT_BIT) & CLI_FAULT_BIT) != 0u64,
{
    assert(((w | 0x8000_0000_0000_0000u64) & 0x8000_0000_0000_0000u64) != 0u64) by (bit_vector);
}

proof fn lemma_nss_pam_latch_roundtrip(faulted: bool, sessions: u32)
    ensures
        ((spec_pack_nss_pam(faulted, sessions) & NSS_PAM_FAULT_BIT) != 0u64) == faulted,
        (spec_pack_nss_pam(faulted, sessions) & NSS_PAM_SESSIONS_MASK) == (sessions as u64),
{
    assert(((spec_pack_nss_pam(faulted, sessions) & 0x8000_0000_0000_0000u64) != 0u64) == faulted)
        by (bit_vector);
    assert((spec_pack_nss_pam(faulted, sessions) & 0xFFFF_FFFFu64) == (sessions as u64))
        by (bit_vector);
}

proof fn lemma_safe_field_byte_excludes_colon_and_ctrl(b: u8)
    ensures
        spec_is_safe_field_byte(b) ==> (b >= 0x20u8 && b != 0x7fu8 && b != 0x3au8),
        b == 0u8 ==> !spec_is_safe_field_byte(b),
        b == 0x0au8 ==> !spec_is_safe_field_byte(b),
        b == 0x3au8 ==> !spec_is_safe_field_byte(b),
{
}

proof fn lemma_dynamic_uid_range_ordered()
    ensures
        DYNAMIC_UID_MIN < DYNAMIC_UID_MAX,
        MAX_CLI_ARGS > 0,
        MAX_CLI_ARG_LEN > 0,
        MAX_VARLINK_MSG_BYTES >= MAX_CLI_ARG_LEN,
        MAX_NSS_ACCOUNTS > 0,
        MAX_PAM_HANDLES > 0,
        MAX_GROUP_MEMBERS > 0,
        MAX_NSS_FIELD_BYTES == 255,
{
}

proof fn lemma_canonical_exit_codes_bounded()
    ensures
        spec_is_canonical_exit(0),
        spec_is_canonical_exit(3),
        spec_is_canonical_exit(4),
        !spec_is_canonical_exit(-1i32),
        !spec_is_canonical_exit(6i32),
{
}

proof fn lemma_nss_and_pam_status_codes_distinct()
    ensures
        NSS_STATUS_TRYAGAIN != NSS_STATUS_UNAVAIL,
        NSS_STATUS_UNAVAIL != NSS_STATUS_NOTFOUND,
        NSS_STATUS_NOTFOUND != NSS_STATUS_SUCCESS,
        PAM_SUCCESS != PAM_SESSION_ERR,
        PAM_SUCCESS != PAM_IGNORE,
{
}

} // verus!

fn main() {}
