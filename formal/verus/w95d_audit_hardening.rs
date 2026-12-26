use vstd::prelude::*;

verus! {

pub const MAX_ZFS_GEN: u64 = 1_000_000;
pub const MAX_JOB_ID_LEN: usize = 64;
pub const MAX_BOOT_SEGMENTS: usize = 64;
pub const MAX_BURST_NAME_LEN: usize = 64;

pub open spec fn zfs_rollback_bounds_ok(
    active_gen: u64,
    target_gen: u64,
    rollback_snapshot_present: bool,
    ashift_12: bool,
) -> bool {
    ashift_12
        && rollback_snapshot_present
        && active_gen > 0
        && active_gen <= MAX_ZFS_GEN
        && target_gen > 0
        && target_gen <= MAX_ZFS_GEN
        && active_gen != target_gen
}

pub open spec fn ascii_lower_byte(b: u8) -> u8 {
    if b >= 65 && b <= 90 { (b + 32) as u8 } else { b }
}

pub open spec fn is_rpool_ascii_ci(b0: u8, b1: u8, b2: u8, b3: u8, b4: u8) -> bool {
    ascii_lower_byte(b0) == 114u8
        && ascii_lower_byte(b1) == 112u8
        && ascii_lower_byte(b2) == 111u8
        && ascii_lower_byte(b3) == 111u8
        && ascii_lower_byte(b4) == 108u8
}

pub open spec fn pool_allowed_spec(len: usize, has_rpool_ci: bool, valid_chars: bool) -> bool {
    len > 0 && len <= 64 && !has_rpool_ci && valid_chars
}

pub open spec fn job_id_valid_spec(len: usize, first_byte: u8, all_allowed: bool) -> bool {
    len > 0 && len <= MAX_JOB_ID_LEN && first_byte != 45u8 && all_allowed
}

pub open spec fn burst_ident_valid_spec(len: usize, first_byte: u8, has_dotdot: bool, all_allowed: bool) -> bool {
    len > 0 && len <= MAX_BURST_NAME_LEN && first_byte != 45u8 && !has_dotdot && all_allowed
}

pub open spec fn boot_mount_depth_step(depth: usize, is_push: bool, is_pop: bool) -> (bool, usize) {
    if is_pop {
        if depth > 0 { (false, (depth - 1) as usize) } else { (false, 0) }
    } else if is_push {
        if depth >= MAX_BOOT_SEGMENTS { (true, depth) } else { (false, (depth + 1) as usize) }
    } else {
        (false, depth)
    }
}

pub proof fn proof_active_gen_bounded(
    active_gen: u64,
    target_gen: u64,
    rollback_snapshot_present: bool,
    ashift_12: bool,
)
    requires
        zfs_rollback_bounds_ok(active_gen, target_gen, rollback_snapshot_present, ashift_12),
    ensures
        active_gen > 0 && active_gen <= MAX_ZFS_GEN,
        target_gen > 0 && target_gen <= MAX_ZFS_GEN,
        active_gen != target_gen,
{
}

pub proof fn proof_active_gen_above_max_rejected(active_gen: u64, target_gen: u64)
    requires
        active_gen > MAX_ZFS_GEN,
    ensures
        !zfs_rollback_bounds_ok(active_gen, target_gen, true, true),
{
}

pub proof fn proof_rpool_uppercase_matches_lowercase()
    ensures
        is_rpool_ascii_ci(82u8, 80u8, 79u8, 79u8, 76u8),
        is_rpool_ascii_ci(82u8, 112u8, 111u8, 111u8, 108u8),
        is_rpool_ascii_ci(114u8, 112u8, 111u8, 111u8, 108u8),
{
}

pub proof fn proof_pool_denylists_rpool_ci(len: usize, valid_chars: bool)
    ensures
        !pool_allowed_spec(len, true, valid_chars),
{
}

pub proof fn proof_ascii_lower_idempotent(b: u8)
    ensures
        ascii_lower_byte(ascii_lower_byte(b)) == ascii_lower_byte(b),
{
}

pub proof fn proof_job_id_rejects_leading_hyphen(len: usize, all_allowed: bool)
    ensures
        !job_id_valid_spec(len, 45u8, all_allowed),
{
}

pub proof fn proof_job_id_bounds(len: usize, first_byte: u8, all_allowed: bool)
    requires
        job_id_valid_spec(len, first_byte, all_allowed),
    ensures
        1 <= len && len <= MAX_JOB_ID_LEN,
        first_byte != 45u8,
{
}

pub proof fn proof_burst_ident_rejects_hyphen_and_dotdot(len: usize, all_allowed: bool)
    ensures
        !burst_ident_valid_spec(len, 45u8, false, all_allowed),
        !burst_ident_valid_spec(len, 97u8, true, all_allowed),
{
}

pub proof fn proof_boot_depth_overflow_fails_closed()
    ensures
        boot_mount_depth_step(MAX_BOOT_SEGMENTS, true, false).0 == true,
{
}

pub proof fn proof_boot_depth_pop_never_underflows(depth: usize)
    requires
        depth <= MAX_BOOT_SEGMENTS,
    ensures
        boot_mount_depth_step(depth, false, true).1 <= depth,
        boot_mount_depth_step(depth, false, true).1 <= MAX_BOOT_SEGMENTS,
{
}

pub proof fn proof_boot_depth_push_bounded(depth: usize)
    requires
        depth < MAX_BOOT_SEGMENTS,
    ensures
        !boot_mount_depth_step(depth, true, false).0,
        boot_mount_depth_step(depth, true, false).1 == depth + 1,
        boot_mount_depth_step(depth, true, false).1 <= MAX_BOOT_SEGMENTS,
{
}

pub proof fn proof_smoke_status_requires_all_gates(
    philia_seen: bool,
    elysia_seen: bool,
    exit_seen: bool,
    svm_seen: bool,
    timed_out: bool,
    qemu_rc: i32,
)
    requires
        philia_seen && elysia_seen && exit_seen && svm_seen && !timed_out && qemu_rc == 0,
    ensures
        svm_seen && !timed_out && qemu_rc == 0,
{
}

} // verus!

fn main() {}
