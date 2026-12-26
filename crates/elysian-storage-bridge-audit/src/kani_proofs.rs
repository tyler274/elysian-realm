//! Zero-`kani::assume` bounded model-checking proofs for `elysian-storage-bridge-audit`.

use crate::l1_provision_audit::{
    HOST_DENY_PID_A, HOST_DENY_PID_B, HOST_DENY_VID, L1_TARGET_PID, L1_TARGET_VID, MIN_NVME_ASHIFT,
    is_l1_format_permitted,
};
use crate::nfs_audit::{NFS_NOBODY_UID, effective_uid, is_stateid_valid};
use crate::rdma_audit::is_rdma_access_valid;
use crate::zfs_audit::is_zfs_access_allowed;

#[kani::proof]
fn kani_zfs_denylist_and_ro_cas_never_bypassed() {
    let allowed: bool = kani::any();
    let protected: bool = kani::any();
    let traversal: bool = kani::any();
    let symlink_esc: bool = kani::any();
    let key_path: bool = kani::any();
    let rw: bool = kani::any();
    let ro_only: bool = kani::any();

    if is_zfs_access_allowed(
        allowed,
        protected,
        traversal,
        symlink_esc,
        key_path,
        rw,
        ro_only,
    ) {
        assert!(allowed);
        assert!(!protected);
        assert!(!traversal);
        assert!(!symlink_esc);
        assert!(!key_path);
        assert!(!(rw && ro_only));
    }
}

#[kani::proof]
fn kani_l1_host_nvme_always_blocked() {
    let pid: u16 = kani::any();
    let sentinel: bool = kani::any();
    let is_virt: bool = kani::any();
    let mounted: bool = kani::any();
    let ashift: u8 = kani::any();

    if pid == HOST_DENY_PID_A || pid == HOST_DENY_PID_B {
        assert!(!is_l1_format_permitted(
            HOST_DENY_VID,
            pid,
            sentinel,
            is_virt,
            mounted,
            ashift
        ));
    }
    if is_l1_format_permitted(
        L1_TARGET_VID,
        L1_TARGET_PID,
        sentinel,
        false,
        mounted,
        ashift,
    ) {
        assert!(sentinel);
        assert!(!mounted);
        assert!(ashift >= MIN_NVME_ASHIFT);
    }
}

#[kani::proof]
fn kani_nfs_squash_and_stateid_sound() {
    let uid: u32 = kani::any();
    let root_squash: bool = kani::any();
    let all_squash: bool = kani::any();
    if all_squash || (root_squash && uid == 0) {
        assert_eq!(effective_uid(uid, root_squash, all_squash), NFS_NOBODY_UID);
    }

    let exp_epoch: u64 = kani::any();
    let got_epoch: u64 = kani::any();
    let cur_seq: u32 = kani::any();
    let got_seq: u32 = kani::any();
    let exp_tok: u64 = kani::any();
    let got_tok: u64 = kani::any();
    if is_stateid_valid(exp_epoch, got_epoch, cur_seq, got_seq, exp_tok, got_tok) {
        assert_eq!(exp_epoch, got_epoch);
        assert_eq!(exp_tok, got_tok);
        assert!(cur_seq < u32::MAX);
        assert_eq!(got_seq, cur_seq + 1);
    }
}

#[kani::proof]
fn kani_rdma_access_prevents_uaf_pd_mismatch_perm_and_oob() {
    let active: bool = kani::any();
    let mr_pd: u32 = kani::any();
    let qp_pd: u32 = kani::any();
    let mr_gen: u64 = kani::any();
    let req_gen: u64 = kani::any();
    let mr_rkey: u32 = kani::any();
    let req_rkey: u32 = kani::any();
    let mr_base: u64 = kani::any();
    let mr_len: u64 = kani::any();
    let req_addr: u64 = kani::any();
    let req_len: u64 = kani::any();
    let mr_perm: u8 = kani::any();
    let req_perm: u8 = kani::any();

    if is_rdma_access_valid(
        active, mr_pd, qp_pd, mr_gen, req_gen, mr_rkey, req_rkey, mr_base, mr_len, req_addr,
        req_len, mr_perm, req_perm,
    ) {
        assert!(active);
        assert_eq!(mr_pd, qp_pd);
        assert_eq!(mr_gen, req_gen);
        assert_eq!(mr_rkey, req_rkey);
        assert!(req_len > 0);
        assert!(req_perm > 0);
        assert_eq!(req_perm & mr_perm, req_perm);
        assert!(req_addr >= mr_base);
        let mr_end = mr_base.checked_add(mr_len).unwrap();
        let req_end = req_addr.checked_add(req_len).unwrap();
        assert!(req_end <= mr_end);
    }
}
