// Wave 82 Track 82E (DAB-1491, DAB-1213): M30 Purple-Team security invariants.
// Mirrors pure scalar kernels in crates/elysian-storage-bridge-audit/src/.
// Verify standalone WITHOUT --crate-type=lib.

use vstd::prelude::*;

verus! {

pub spec const HOST_DENY_VID: u16 = 0x144d;
pub spec const HOST_DENY_PID_A: u16 = 0xa80a;
pub spec const HOST_DENY_PID_B: u16 = 0xa80c;
pub spec const L1_TARGET_VID: u16 = 0x0bda;
pub spec const L1_TARGET_PID: u16 = 0x9210;
pub spec const MIN_NVME_ASHIFT: u8 = 12;
pub spec const NFS_NOBODY_UID: u32 = 65534;

pub open spec fn is_zfs_access_allowed_spec(
    is_allowed_dataset: bool,
    is_protected_root: bool,
    has_traversal: bool,
    has_symlink_escape: bool,
    is_key_path: bool,
    is_rw: bool,
    is_ro_only_dataset: bool,
) -> bool {
    is_allowed_dataset
        && !is_protected_root
        && !has_traversal
        && !has_symlink_escape
        && !is_key_path
        && !(is_rw && is_ro_only_dataset)
}

pub open spec fn is_l1_format_permitted_spec(
    vid: u16,
    pid: u16,
    has_explicit_sentinel: bool,
    is_virtual_image: bool,
    is_mounted_or_rpool: bool,
    ashift: u8,
) -> bool {
    let denied_host = vid == HOST_DENY_VID && (pid == HOST_DENY_PID_A || pid == HOST_DENY_PID_B);
    !is_mounted_or_rpool
        && !denied_host
        && has_explicit_sentinel
        && ashift >= MIN_NVME_ASHIFT
        && (is_virtual_image || (vid == L1_TARGET_VID && pid == L1_TARGET_PID))
}

pub open spec fn effective_uid_spec(client_uid: u32, root_squash: bool, all_squash: bool) -> u32 {
    if all_squash || (root_squash && client_uid == 0) {
        NFS_NOBODY_UID
    } else {
        client_uid
    }
}

pub open spec fn is_stateid_valid_spec(
    expected_boot_epoch: u64,
    got_boot_epoch: u64,
    current_seqid: u32,
    got_seqid: u32,
    expected_token: u64,
    got_token: u64,
) -> bool {
    got_boot_epoch == expected_boot_epoch
        && got_token == expected_token
        && current_seqid < u32::MAX
        && got_seqid == current_seqid + 1
}

pub open spec fn is_rdma_access_valid_spec(
    mr_active: bool,
    mr_pd: u32,
    qp_pd: u32,
    mr_gen: u64,
    req_gen: u64,
    mr_rkey: u32,
    req_rkey: u32,
    mr_base: u64,
    mr_len: u64,
    req_addr: u64,
    req_len: u64,
    mr_perm: u8,
    req_perm: u8,
) -> bool {
    mr_active
        && mr_pd == qp_pd
        && mr_gen == req_gen
        && mr_rkey == req_rkey
        && req_len > 0
        && req_perm > 0
        && (req_perm & mr_perm) == req_perm
        && (mr_base as int) + (mr_len as int) <= (u64::MAX as int)
        && (req_addr as int) + (req_len as int) <= (u64::MAX as int)
        && req_addr >= mr_base
        && (req_addr as int) + (req_len as int) <= (mr_base as int) + (mr_len as int)
}

proof fn lemma_zfs_protected_root_denied(a: bool, t: bool, s: bool, k: bool, rw: bool, ro: bool)
    ensures
        !is_zfs_access_allowed_spec(a, true, t, s, k, rw, ro),
{
}

proof fn lemma_zfs_traversal_denied(a: bool, p: bool, s: bool, k: bool, rw: bool, ro: bool)
    ensures
        !is_zfs_access_allowed_spec(a, p, true, s, k, rw, ro),
{
}

proof fn lemma_zfs_symlink_escape_denied(a: bool, p: bool, t: bool, k: bool, rw: bool, ro: bool)
    ensures
        !is_zfs_access_allowed_spec(a, p, t, true, k, rw, ro),
{
}

proof fn lemma_zfs_key_path_denied(a: bool, p: bool, t: bool, s: bool, rw: bool, ro: bool)
    ensures
        !is_zfs_access_allowed_spec(a, p, t, s, true, rw, ro),
{
}

proof fn lemma_zfs_outside_scope_denied(p: bool, t: bool, s: bool, k: bool, rw: bool, ro: bool)
    ensures
        !is_zfs_access_allowed_spec(false, p, t, s, k, rw, ro),
{
}

proof fn lemma_zfs_rw_on_ro_cas_denied(a: bool, p: bool, t: bool, s: bool, k: bool)
    ensures
        !is_zfs_access_allowed_spec(a, p, t, s, k, true, true),
{
}

proof fn lemma_zfs_non_vacuity()
    ensures
        is_zfs_access_allowed_spec(true, false, false, false, false, false, true),
        is_zfs_access_allowed_spec(true, false, false, false, false, true, false),
        !is_zfs_access_allowed_spec(true, false, false, false, false, true, true),
{
}

proof fn lemma_l1_blocks_host_nvme_a(sent: bool, virt: bool, mnt: bool, ashift: u8)
    ensures
        !is_l1_format_permitted_spec(HOST_DENY_VID, HOST_DENY_PID_A, sent, virt, mnt, ashift),
{
}

proof fn lemma_l1_blocks_host_nvme_b(sent: bool, virt: bool, mnt: bool, ashift: u8)
    ensures
        !is_l1_format_permitted_spec(HOST_DENY_VID, HOST_DENY_PID_B, sent, virt, mnt, ashift),
{
}

proof fn lemma_l1_blocks_missing_sentinel(vid: u16, pid: u16, virt: bool, mnt: bool, ashift: u8)
    ensures
        !is_l1_format_permitted_spec(vid, pid, false, virt, mnt, ashift),
{
}

proof fn lemma_l1_blocks_mounted_or_rpool(vid: u16, pid: u16, sent: bool, virt: bool, ashift: u8)
    ensures
        !is_l1_format_permitted_spec(vid, pid, sent, virt, true, ashift),
{
}

proof fn lemma_l1_blocks_low_ashift(vid: u16, pid: u16, sent: bool, virt: bool, mnt: bool, ashift: u8)
    requires
        ashift < MIN_NVME_ASHIFT,
    ensures
        !is_l1_format_permitted_spec(vid, pid, sent, virt, mnt, ashift),
{
}

proof fn lemma_l1_non_virtual_requires_exact_vid_pid(vid: u16, pid: u16, sent: bool, mnt: bool, ashift: u8)
    requires
        vid != L1_TARGET_VID || pid != L1_TARGET_PID,
    ensures
        !is_l1_format_permitted_spec(vid, pid, sent, false, mnt, ashift),
{
}

proof fn lemma_l1_non_vacuity()
    ensures
        is_l1_format_permitted_spec(L1_TARGET_VID, L1_TARGET_PID, true, false, false, 12),
        is_l1_format_permitted_spec(0, 0, true, true, false, 12),
        !is_l1_format_permitted_spec(HOST_DENY_VID, HOST_DENY_PID_A, true, false, false, 12),
{
}

proof fn lemma_nfs_root_squash_maps_zero()
    ensures
        effective_uid_spec(0, true, false) == NFS_NOBODY_UID,
{
}

proof fn lemma_nfs_all_squash_maps_any(uid: u32, root_squash: bool)
    ensures
        effective_uid_spec(uid, root_squash, true) == NFS_NOBODY_UID,
{
}

proof fn lemma_nfs_stateid_rejects_stale_epoch(e1: u64, e2: u64, c: u32, g: u32, t1: u64, t2: u64)
    requires
        e1 != e2,
    ensures
        !is_stateid_valid_spec(e1, e2, c, g, t1, t2),
{
}

proof fn lemma_nfs_stateid_rejects_replay_and_forgery(e: u64, c: u32, g: u32, t1: u64, t2: u64)
    requires
        g != c + 1 || t1 != t2 || c == u32::MAX,
    ensures
        !is_stateid_valid_spec(e, e, c, g, t1, t2),
{
}

proof fn lemma_rdma_inactive_mr_uaf_denied(
    mr_pd: u32, qp_pd: u32, mr_gen: u64, req_gen: u64, mr_rkey: u32, req_rkey: u32,
    mr_base: u64, mr_len: u64, req_addr: u64, req_len: u64, mr_perm: u8, req_perm: u8,
)
    ensures
        !is_rdma_access_valid_spec(
            false, mr_pd, qp_pd, mr_gen, req_gen, mr_rkey, req_rkey,
            mr_base, mr_len, req_addr, req_len, mr_perm, req_perm,
        ),
{
}

proof fn lemma_rdma_pd_or_gen_or_rkey_mismatch_denied(
    mr_pd: u32, qp_pd: u32, mr_gen: u64, req_gen: u64, mr_rkey: u32, req_rkey: u32,
    mr_base: u64, mr_len: u64, req_addr: u64, req_len: u64, mr_perm: u8, req_perm: u8,
)
    requires
        mr_pd != qp_pd || mr_gen != req_gen || mr_rkey != req_rkey,
    ensures
        !is_rdma_access_valid_spec(
            true, mr_pd, qp_pd, mr_gen, req_gen, mr_rkey, req_rkey,
            mr_base, mr_len, req_addr, req_len, mr_perm, req_perm,
        ),
{
}

proof fn lemma_rdma_perm_escalation_denied(
    mr_pd: u32, mr_gen: u64, mr_rkey: u32,
    mr_base: u64, mr_len: u64, req_addr: u64, req_len: u64, mr_perm: u8, req_perm: u8,
)
    requires
        req_perm == 0 || (req_perm & mr_perm) != req_perm,
    ensures
        !is_rdma_access_valid_spec(
            true, mr_pd, mr_pd, mr_gen, mr_gen, mr_rkey, mr_rkey,
            mr_base, mr_len, req_addr, req_len, mr_perm, req_perm,
        ),
{
}

proof fn lemma_rdma_oob_or_overflow_denied(
    mr_pd: u32, mr_gen: u64, mr_rkey: u32,
    mr_base: u64, mr_len: u64, req_addr: u64, req_len: u64, mr_perm: u8, req_perm: u8,
)
    requires
        req_len == 0
            || req_addr < mr_base
            || (req_addr as int) + (req_len as int) > (mr_base as int) + (mr_len as int)
            || (req_addr as int) + (req_len as int) > (u64::MAX as int),
    ensures
        !is_rdma_access_valid_spec(
            true, mr_pd, mr_pd, mr_gen, mr_gen, mr_rkey, mr_rkey,
            mr_base, mr_len, req_addr, req_len, mr_perm, req_perm,
        ),
{
}

proof fn lemma_rdma_non_vacuity()
    ensures
        is_rdma_access_valid_spec(true, 7, 7, 3, 3, 99, 99, 4096, 4096, 4096, 256, 5, 4),
        !is_rdma_access_valid_spec(true, 7, 7, 3, 3, 99, 99, 4096, 4096, 4096, 256, 5, 8),
        !is_rdma_access_valid_spec(true, 7, 7, 3, 2, 99, 99, 4096, 4096, 4096, 256, 5, 4),
{
    assert((4u8 & 5u8) == 4u8) by (bit_vector);
    assert((8u8 & 5u8) == 0u8) by (bit_vector);
}

proof fn lemma_nfs_non_vacuity()
    ensures
        is_stateid_valid_spec(7, 7, 10, 11, 42, 42),
        !is_stateid_valid_spec(7, 7, 10, 10, 42, 42),
        effective_uid_spec(1000, true, false) == 1000,
{
}

} // verus!

fn main() {}
