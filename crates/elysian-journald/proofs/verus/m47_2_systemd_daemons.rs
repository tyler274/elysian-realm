// Standalone Verus formal specification for M47.2 (DAB-2002):
// Pure-safe `elysian-journald`, `elysian-logind`, and `elysian-sysdaemons`
// retention, session lifecycle, inhibitor bitmask, and system UID/GID bounds.

use vstd::prelude::*;

verus! {

pub const MAX_JOURNAL_ENTRIES: usize = 4_096;
pub const MAX_ROTATED_SEGMENTS: usize = 16;
pub const MAX_SEATS: usize = 16;
pub const MAX_SESSIONS: usize = 256;
pub const MAX_INHIBITORS: usize = 128;
pub const INHIBIT_ALL: u8 = 0x0f;
pub const MAX_TMPFILES_RULES: usize = 1_024;
pub const MAX_SYSUSERS_ENTRIES: usize = 512;
pub const SYS_ID_MIN: u32 = 100;
pub const SYS_ID_MAX: u32 = 999;
pub const MAX_DNS_CACHE_ENTRIES: usize = 1_024;

pub open spec fn spec_within_retention(
    entries: usize,
    max_entries: usize,
    bytes: usize,
    max_bytes: usize,
) -> bool {
    entries <= max_entries && bytes <= max_bytes
}

pub open spec fn spec_session_terminal(state: u8) -> bool {
    state == 3u8
}

pub open spec fn spec_session_transition_ok(from: u8, to: u8) -> bool {
    !spec_session_terminal(from)
        && ((from == 0u8 && (to == 1u8 || to == 2u8 || to == 3u8))
            || (from == 1u8 && (to == 2u8 || to == 3u8))
            || (from == 2u8 && (to == 1u8 || to == 3u8)))
}

pub open spec fn spec_inhibit_valid(mask: u8) -> bool {
    mask != 0u8 && (mask & !INHIBIT_ALL) == 0u8
}

pub open spec fn spec_is_system_id(id: u32) -> bool {
    id >= SYS_ID_MIN && id <= SYS_ID_MAX
}

pub proof fn lemma_retention_bounds_hold(entries: usize, max_entries: usize, bytes: usize, max_bytes: usize)
    requires
        spec_within_retention(entries, max_entries, bytes, max_bytes),
    ensures
        entries <= max_entries,
        bytes <= max_bytes,
{
}

pub proof fn lemma_closing_session_absorbing(to: u8)
    ensures
        !spec_session_transition_ok(3u8, to),
{
}

pub proof fn lemma_live_session_can_terminate(from: u8)
    requires
        from <= 2u8,
    ensures
        spec_session_transition_ok(from, 3u8),
{
}

pub proof fn lemma_inhibit_mask_rejects_zero_and_unknown()
    ensures
        !spec_inhibit_valid(0u8),
        !spec_inhibit_valid(0x10u8),
        spec_inhibit_valid(0x01u8),
        spec_inhibit_valid(INHIBIT_ALL),
{
    assert((0x10u8 & !0x0fu8) != 0u8) by (bit_vector);
    assert((0x01u8 & !0x0fu8) == 0u8) by (bit_vector);
    assert((0x0fu8 & !0x0fu8) == 0u8) by (bit_vector);
}

pub proof fn lemma_system_id_range_sound(id: u32)
    ensures
        spec_is_system_id(id) ==> (id >= SYS_ID_MIN && id <= SYS_ID_MAX),
        !spec_is_system_id(0u32),
        !spec_is_system_id(1000u32),
        spec_is_system_id(SYS_ID_MIN),
        spec_is_system_id(SYS_ID_MAX),
{
}

pub proof fn lemma_daemon_caps_positive()
    ensures
        MAX_JOURNAL_ENTRIES > 0,
        MAX_ROTATED_SEGMENTS > 0,
        MAX_SEATS > 0,
        MAX_SESSIONS > 0,
        MAX_INHIBITORS > 0,
        MAX_TMPFILES_RULES > 0,
        MAX_SYSUSERS_ENTRIES > 0,
        MAX_DNS_CACHE_ENTRIES > 0,
{
}

fn main() {}

} // verus!
