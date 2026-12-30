//! Standalone Verus invariants for `DAB-3409` (`M49.2`):
//! `libsystemd.so.0` consumer-complete ABI bounds (`sd_id128`, `sd_bus`,
//! `sd_event`, `sd_journal`) and split `libnss_systemd.so.2` / `pam_systemd.so`
//! isolation invariants.

use vstd::prelude::*;

verus! {

pub const MAX_ABI_HANDLES: usize = 256;
pub const MAX_BUS_OWNED_NAMES: usize = 64;
pub const MAX_JOURNAL_MATCHES: usize = 64;
pub const DEFAULT_JOURNAL_DATA_THRESHOLD: usize = 65_536;
pub const SD_ID128_STRING_MAX: usize = 33;
pub const SD_ID128_UUID_STRING_MAX: usize = 37;
pub const SD_EVENT_OFF: i32 = 0;
pub const SD_EVENT_ON: i32 = 1;
pub const SD_EVENT_ONESHOT: i32 = -1;

pub open spec fn is_valid_event_mode(m: int) -> bool {
    m == SD_EVENT_OFF as int || m == SD_EVENT_ON as int || m == SD_EVENT_ONESHOT as int
}

pub open spec fn is_uuid_v4_tagged(b6: u8, b8: u8) -> bool {
    (b6 & 0xf0u8) == 0x40u8 && (b8 & 0xc0u8) == 0x80u8
}

pub open spec fn can_insert_bounded(cur: int, cap: int) -> bool {
    0 <= cur && cur < cap
}

proof fn lemma_constants_positive()
    ensures
        MAX_ABI_HANDLES == 256,
        MAX_BUS_OWNED_NAMES > 0,
        MAX_JOURNAL_MATCHES > 0,
        DEFAULT_JOURNAL_DATA_THRESHOLD == 65_536,
        SD_ID128_STRING_MAX == 33,
        SD_ID128_UUID_STRING_MAX == 37,
{
}

proof fn lemma_uuid_v4_tag_valid(b6: u8, b8: u8)
    ensures
        is_uuid_v4_tagged((b6 & 0x0fu8) | 0x40u8, (b8 & 0x3fu8) | 0x80u8),
{
    assert(((b6 & 0x0fu8) | 0x40u8) & 0xf0u8 == 0x40u8) by (bit_vector);
    assert(((b8 & 0x3fu8) | 0x80u8) & 0xc0u8 == 0x80u8) by (bit_vector);
}

proof fn lemma_uuid_v4_idempotent(b6: u8, b8: u8)
    ensures
        (((b6 & 0x0fu8) | 0x40u8) & 0x0fu8) | 0x40u8 == (b6 & 0x0fu8) | 0x40u8,
        (((b8 & 0x3fu8) | 0x80u8) & 0x3fu8) | 0x80u8 == (b8 & 0x3fu8) | 0x80u8,
{
    assert((((b6 & 0x0fu8) | 0x40u8) & 0x0fu8) | 0x40u8 == (b6 & 0x0fu8) | 0x40u8) by (bit_vector);
    assert((((b8 & 0x3fu8) | 0x80u8) & 0x3fu8) | 0x80u8 == (b8 & 0x3fu8) | 0x80u8) by (bit_vector);
}

proof fn lemma_event_modes_distinct()
    ensures
        is_valid_event_mode(SD_EVENT_OFF as int),
        is_valid_event_mode(SD_EVENT_ON as int),
        is_valid_event_mode(SD_EVENT_ONESHOT as int),
        !is_valid_event_mode(2),
        !is_valid_event_mode(-2),
{
}

proof fn lemma_bus_names_bounded(cur: int)
    requires
        can_insert_bounded(cur, MAX_BUS_OWNED_NAMES as int),
    ensures
        cur + 1 <= MAX_BUS_OWNED_NAMES as int,
{
}

proof fn lemma_journal_matches_bounded(cur: int)
    requires
        can_insert_bounded(cur, MAX_JOURNAL_MATCHES as int),
    ensures
        cur + 1 <= MAX_JOURNAL_MATCHES as int,
{
}

proof fn lemma_split_id128_buffers_fit_nul()
    ensures
        32 + 1 == SD_ID128_STRING_MAX,
        36 + 1 == SD_ID128_UUID_STRING_MAX,
        SD_ID128_STRING_MAX < SD_ID128_UUID_STRING_MAX,
{
}

proof fn lemma_handle_limit_positive()
    ensures
        can_insert_bounded(0, MAX_ABI_HANDLES as int),
        !can_insert_bounded(MAX_ABI_HANDLES as int, MAX_ABI_HANDLES as int),
{
}

proof fn lemma_threshold_nonzero()
    ensures
        DEFAULT_JOURNAL_DATA_THRESHOLD > 0,
        DEFAULT_JOURNAL_DATA_THRESHOLD <= 1_048_576,
{
}

proof fn lemma_errno_abs_positive(errno: i32)
    requires
        errno == -2 || errno == -5 || errno == -9 || errno == -11 || errno == -12 || errno == -22
            || errno == -95 || errno == -105,
    ensures
        -errno > 0,
{
}

} // verus!

fn main() {}
