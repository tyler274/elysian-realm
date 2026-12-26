//! Verus invariants for `crates/elysian-zfs-delegate` (`DAB-1488`, `M30.2`,
//! `DAB-1213`): allowlisted `agents/elysian/*` scopes, RO CAS protection,
//! `NFSv4.2` `root_squash`, `virtiofs` tag length, and lock-free CoW session
//! state transitions.

use vstd::prelude::*;

verus! {

pub const MAX_VIRTIOFS_TAG_LEN: usize = 36;
pub const MAX_CONCURRENT_SESSIONS: u32 = 32;
pub const MAX_SESSION_EPOCH: u32 = 0x0FFF_FFFFu32;
pub const MAX_SESSION_NAME_LEN: usize = 48;

pub const SCOPE_CACHE: u8 = 0;
pub const SCOPE_SRC: u8 = 1;
pub const SCOPE_CI: u8 = 2;
pub const SCOPE_FORGE: u8 = 3;
pub const SCOPE_VMS: u8 = 4;

pub const MODE_RO_CAS: u8 = 0;
pub const MODE_RW_CLONE: u8 = 1;

pub const PHASE_IDLE: u8 = 0;
pub const PHASE_CLONED: u8 = 1;
pub const PHASE_MOUNTED: u8 = 2;
pub const PHASE_ROLLING_BACK: u8 = 3;
pub const PHASE_REVOKED: u8 = 4;

pub open spec fn spec_is_cas_base(scope: u8, is_child: bool) -> bool {
    (scope == SCOPE_CACHE || scope == SCOPE_SRC) && !is_child
}

pub open spec fn spec_dataset_allowed(
    is_rpool: bool,
    has_key: bool,
    has_dot_zfs: bool,
    in_allowlist: bool,
    scope: u8,
    is_child: bool,
    mode: u8,
) -> bool {
    !is_rpool
        && !has_key
        && !has_dot_zfs
        && in_allowlist
        && !(spec_is_cas_base(scope, is_child) && mode == MODE_RW_CLONE)
}

pub open spec fn spec_nfs_ok(
    has_root_squash: bool,
    has_no_root_squash: bool,
    has_ro: bool,
    has_rw: bool,
    mode: u8,
) -> bool {
    has_root_squash
        && !has_no_root_squash
        && !(has_ro && has_rw)
        && (mode != MODE_RO_CAS || (has_ro && !has_rw))
}

pub open spec fn spec_virtiofs_tag_ok(len: usize) -> bool {
    len >= 1usize && len <= MAX_VIRTIOFS_TAG_LEN
}

pub open spec fn spec_pack_session(phase: u8, epoch: u32, active: u32) -> u64 {
    (((phase & 0xFu8) as u64) << 60u64)
        | (((epoch & MAX_SESSION_EPOCH) as u64) << 32u64)
        | (active as u64)
}

pub open spec fn spec_clamp_cap(max_sessions: u32) -> u32 {
    if max_sessions == 0u32 {
        1u32
    } else if max_sessions > MAX_CONCURRENT_SESSIONS {
        MAX_CONCURRENT_SESSIONS
    } else {
        max_sessions
    }
}

pub open spec fn spec_can_clone(phase: u8, epoch: u32, active: u32, cap: u32) -> bool {
    (phase == PHASE_IDLE || phase == PHASE_CLONED)
        && active < cap
        && epoch < MAX_SESSION_EPOCH
}

pub open spec fn spec_can_mount(phase: u8, epoch: u32, expected_epoch: u32) -> bool {
    phase == PHASE_CLONED && expected_epoch <= MAX_SESSION_EPOCH && epoch == expected_epoch
}

pub open spec fn spec_can_finish_rollback(phase: u8, epoch: u32, expected_epoch: u32) -> bool {
    phase == PHASE_ROLLING_BACK
        && expected_epoch <= MAX_SESSION_EPOCH
        && epoch == expected_epoch
        && epoch < MAX_SESSION_EPOCH
}

pub proof fn lemma_rpool_always_denied(
    has_key: bool,
    has_dot_zfs: bool,
    in_allowlist: bool,
    scope: u8,
    is_child: bool,
    mode: u8,
)
    ensures
        !spec_dataset_allowed(true, has_key, has_dot_zfs, in_allowlist, scope, is_child, mode),
{
}

pub proof fn lemma_key_material_always_denied(
    is_rpool: bool,
    has_dot_zfs: bool,
    in_allowlist: bool,
    scope: u8,
    is_child: bool,
    mode: u8,
)
    ensures
        !spec_dataset_allowed(is_rpool, true, has_dot_zfs, in_allowlist, scope, is_child, mode),
{
}

pub proof fn lemma_dot_zfs_always_denied(
    is_rpool: bool,
    has_key: bool,
    in_allowlist: bool,
    scope: u8,
    is_child: bool,
    mode: u8,
)
    ensures
        !spec_dataset_allowed(is_rpool, has_key, true, in_allowlist, scope, is_child, mode),
{
}

pub proof fn lemma_outside_allowlist_denied(
    is_rpool: bool,
    has_key: bool,
    has_dot_zfs: bool,
    scope: u8,
    is_child: bool,
    mode: u8,
)
    ensures
        !spec_dataset_allowed(is_rpool, has_key, has_dot_zfs, false, scope, is_child, mode),
{
}

pub proof fn lemma_cas_base_forbids_rw(
    is_rpool: bool,
    has_key: bool,
    has_dot_zfs: bool,
    in_allowlist: bool,
)
    ensures
        !spec_dataset_allowed(is_rpool, has_key, has_dot_zfs, in_allowlist, SCOPE_CACHE, false, MODE_RW_CLONE),
        !spec_dataset_allowed(is_rpool, has_key, has_dot_zfs, in_allowlist, SCOPE_SRC, false, MODE_RW_CLONE),
{
}

pub proof fn lemma_cas_child_clone_allows_rw()
    ensures
        spec_dataset_allowed(false, false, false, true, SCOPE_CACHE, true, MODE_RW_CLONE),
        spec_dataset_allowed(false, false, false, true, SCOPE_SRC, true, MODE_RW_CLONE),
{
}

pub proof fn lemma_nfs_forbids_no_root_squash(
    has_root_squash: bool,
    has_ro: bool,
    has_rw: bool,
    mode: u8,
)
    ensures
        !spec_nfs_ok(has_root_squash, true, has_ro, has_rw, mode),
        !spec_nfs_ok(false, false, has_ro, has_rw, mode),
{
}

pub proof fn lemma_nfs_ro_cas_forbids_rw(has_root_squash: bool, has_no_root_squash: bool, has_ro: bool)
    ensures
        !spec_nfs_ok(has_root_squash, has_no_root_squash, has_ro, true, MODE_RO_CAS),
        !spec_nfs_ok(has_root_squash, has_no_root_squash, false, false, MODE_RO_CAS),
{
}

pub proof fn lemma_virtiofs_tag_bounds(len: usize)
    ensures
        !spec_virtiofs_tag_ok(0usize),
        len > MAX_VIRTIOFS_TAG_LEN ==> !spec_virtiofs_tag_ok(len),
{
}

pub proof fn lemma_cap_clamp_in_bounds(max_sessions: u32)
    ensures
        spec_clamp_cap(max_sessions) >= 1u32,
        spec_clamp_cap(max_sessions) <= MAX_CONCURRENT_SESSIONS,
{
}

pub proof fn lemma_revoked_blocks_clone(epoch: u32, active: u32, cap: u32)
    ensures
        !spec_can_clone(PHASE_REVOKED, epoch, active, cap),
{
}

pub proof fn lemma_revoked_blocks_mount(epoch: u32, expected: u32)
    ensures
        !spec_can_mount(PHASE_REVOKED, epoch, expected),
{
}

pub proof fn lemma_revoked_blocks_rollback_finish(epoch: u32, expected: u32)
    ensures
        !spec_can_finish_rollback(PHASE_REVOKED, epoch, expected),
{
}

pub proof fn lemma_clone_blocks_at_cap(phase: u8, epoch: u32, cap: u32)
    ensures
        !spec_can_clone(phase, epoch, cap, cap),
{
}

pub proof fn lemma_clone_blocks_at_max_epoch(phase: u8, active: u32, cap: u32)
    ensures
        !spec_can_clone(phase, MAX_SESSION_EPOCH, active, cap),
{
}

pub proof fn lemma_session_pack_roundtrip(phase: u8, epoch: u32, active: u32)
    requires
        phase <= 4u8,
        epoch <= MAX_SESSION_EPOCH,
    ensures
        (spec_pack_session(phase, epoch, active) >> 60u64) == (phase as u64),
        ((spec_pack_session(phase, epoch, active) >> 32u64) & (MAX_SESSION_EPOCH as u64)) == (epoch as u64),
        (spec_pack_session(phase, epoch, active) & 0xFFFF_FFFFu64) == (active as u64),
{
    assert(((((phase & 0xFu8) as u64) << 60u64) | (((epoch & 0x0FFF_FFFFu32) as u64) << 32u64) | (active as u64)) >> 60u64 == (phase as u64))
        by (bit_vector)
        requires phase <= 4u8, epoch <= 0x0FFF_FFFFu32;
    assert((((((phase & 0xFu8) as u64) << 60u64) | (((epoch & 0x0FFF_FFFFu32) as u64) << 32u64) | (active as u64)) >> 32u64) & 0x0FFF_FFFFu64 == (epoch as u64))
        by (bit_vector)
        requires phase <= 4u8, epoch <= 0x0FFF_FFFFu32;
    assert(((((phase & 0xFu8) as u64) << 60u64) | (((epoch & 0x0FFF_FFFFu32) as u64) << 32u64) | (active as u64)) & 0xFFFF_FFFFu64 == (active as u64))
        by (bit_vector)
        requires phase <= 4u8, epoch <= 0x0FFF_FFFFu32;
}

} // verus!

fn main() {}
