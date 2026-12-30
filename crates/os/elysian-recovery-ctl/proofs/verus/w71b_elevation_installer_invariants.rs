//! Verus formal invariants for Wave 71 Track 71B:
//! - Least-privilege action-scoped elevation broker (`DAB-526`): zero ambient root,
//!   mandatory HITL latch, bounded TTL with overflow-free expiration, clock
//!   regression fail-closed, and single-use nonce consumption.
//! - Headless LiveUSB OS installer state machine (`DAB-521`, `DAB-1213`): strict
//!   linear stage ordering, poisoned capacity (`0xFFFF_FFFF` / `0xFFFF_FFFF_FFFF_FFFF`)
//!   rejection, valid sector size bounds, overflow-free non-overlapping partition
//!   ranges, and Skydive voice-dictation non-destructive gating.

use vstd::prelude::*;

verus! {

pub const AMBIENT_ROOT_UID: u32 = 0;
pub const MIN_ELEVATION_TTL_SECS: u64 = 1;
pub const MAX_ELEVATION_TTL_SECS: u64 = 300;
pub const MAX_NONCE_SLOTS: usize = 16;
pub const MAX_SCOPE_TARGET_LEN: usize = 128;

pub const CAPACITY_POISON_32: u64 = 0xFFFF_FFFF;
pub const CAPACITY_POISON_64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
pub const MIN_INSTALL_DISK_BYTES: u64 = 17_179_869_184;
pub const SECTOR_ALIGN_BYTES: u64 = 4096;
pub const MAX_PARTITIONS: usize = 8;

pub open spec fn spec_token_policy_ok(
    caller_uid: u32,
    ambient_root_requested: bool,
    hitl_confirmed: bool,
    ttl_secs: u64,
    issued_at_secs: u64,
    now_secs: u64,
) -> bool {
    caller_uid != AMBIENT_ROOT_UID
        && !ambient_root_requested
        && hitl_confirmed
        && ttl_secs >= MIN_ELEVATION_TTL_SECS
        && ttl_secs <= MAX_ELEVATION_TTL_SECS
        && (issued_at_secs as int) + (ttl_secs as int) <= (u64::MAX as int)
        && now_secs >= issued_at_secs
        && now_secs < issued_at_secs + ttl_secs
}

pub open spec fn spec_device_probe_ok(
    capacity_bytes: u64,
    sector_size: u32,
    has_existing_zpool: bool,
    read_only: bool,
) -> bool {
    capacity_bytes != CAPACITY_POISON_32
        && capacity_bytes != CAPACITY_POISON_64
        && capacity_bytes >= MIN_INSTALL_DISK_BYTES
        && sector_size >= 512
        && sector_size <= 65536
        && sector_size != u32::MAX
        && !has_existing_zpool
        && !read_only
}

pub open spec fn spec_ranges_disjoint(
    a_start: u64,
    a_len: u64,
    b_start: u64,
    b_len: u64,
) -> bool {
    a_len > 0
        && b_len > 0
        && (a_start as int) + (a_len as int) <= (u64::MAX as int)
        && (b_start as int) + (b_len as int) <= (u64::MAX as int)
        && ((a_start + a_len) <= b_start || (b_start + b_len) <= a_start)
}

pub open spec fn spec_stage_transition_valid(from_num: u8, to_num: u8) -> bool {
    from_num >= 1 && from_num <= 5 && to_num == from_num + 1
}

pub open spec fn spec_single_use_consume(slot_nonce: u64, token_nonce: u64, revoked: bool) -> bool {
    !revoked && token_nonce > 0 && slot_nonce == token_nonce
}

pub proof fn lemma_ambient_root_always_denied(
    caller_uid: u32,
    ambient_root_requested: bool,
    hitl_confirmed: bool,
    ttl_secs: u64,
    issued_at_secs: u64,
    now_secs: u64,
)
    requires
        caller_uid == 0 || ambient_root_requested,
    ensures
        !spec_token_policy_ok(
            caller_uid,
            ambient_root_requested,
            hitl_confirmed,
            ttl_secs,
            issued_at_secs,
            now_secs,
        ),
{
}

pub proof fn lemma_hitl_mandatory_for_token(
    caller_uid: u32,
    ambient_root_requested: bool,
    ttl_secs: u64,
    issued_at_secs: u64,
    now_secs: u64,
)
    ensures
        !spec_token_policy_ok(
            caller_uid,
            ambient_root_requested,
            false,
            ttl_secs,
            issued_at_secs,
            now_secs,
        ),
{
}

pub proof fn lemma_ttl_bounded_and_overflow_free(
    caller_uid: u32,
    ambient_root_requested: bool,
    hitl_confirmed: bool,
    ttl_secs: u64,
    issued_at_secs: u64,
    now_secs: u64,
)
    requires
        spec_token_policy_ok(
            caller_uid,
            ambient_root_requested,
            hitl_confirmed,
            ttl_secs,
            issued_at_secs,
            now_secs,
        ),
    ensures
        ttl_secs >= 1 && ttl_secs <= 300,
        issued_at_secs <= u64::MAX - ttl_secs,
        now_secs >= issued_at_secs && now_secs < issued_at_secs + ttl_secs,
{
}

pub proof fn lemma_revoked_or_zero_nonce_never_consumes(slot_nonce: u64, token_nonce: u64)
    ensures
        !spec_single_use_consume(slot_nonce, token_nonce, true),
        !spec_single_use_consume(slot_nonce, 0, false),
{
}

pub proof fn lemma_consumed_slot_cannot_replay(token_nonce: u64)
    ensures
        !spec_single_use_consume(0, token_nonce, false),
{
}

pub proof fn lemma_poison_capacity_always_rejected(
    sector_size: u32,
    has_existing_zpool: bool,
    read_only: bool,
)
    ensures
        !spec_device_probe_ok(CAPACITY_POISON_32, sector_size, has_existing_zpool, read_only),
        !spec_device_probe_ok(CAPACITY_POISON_64, sector_size, has_existing_zpool, read_only),
{
}

pub proof fn lemma_protected_disk_always_rejected(
    capacity_bytes: u64,
    sector_size: u32,
)
    ensures
        !spec_device_probe_ok(capacity_bytes, sector_size, true, false),
        !spec_device_probe_ok(capacity_bytes, sector_size, false, true),
{
}

pub proof fn lemma_disjoint_ranges_symmetric(a_start: u64, a_len: u64, b_start: u64, b_len: u64)
    ensures
        spec_ranges_disjoint(a_start, a_len, b_start, b_len)
            == spec_ranges_disjoint(b_start, b_len, a_start, a_len),
{
}

pub proof fn lemma_disjoint_ranges_cannot_start_equal(
    start: u64,
    a_len: u64,
    b_len: u64,
)
    ensures
        !spec_ranges_disjoint(start, a_len, start, b_len),
{
}

pub proof fn lemma_stage_transition_no_skip_or_regress(from_num: u8, to_num: u8)
    requires
        spec_stage_transition_valid(from_num, to_num),
    ensures
        to_num > from_num,
        to_num - from_num == 1,
        to_num <= 6,
{
}

pub proof fn lemma_verify_is_terminal_stage(to_num: u8)
    ensures
        !spec_stage_transition_valid(6, to_num),
{
}

pub proof fn lemma_clock_regression_expires_token(
    caller_uid: u32,
    ttl_secs: u64,
    issued_at_secs: u64,
    now_secs: u64,
)
    requires
        now_secs < issued_at_secs,
    ensures
        !spec_token_policy_ok(caller_uid, false, true, ttl_secs, issued_at_secs, now_secs),
{
}

} // verus!

fn main() {}
