use super::*;

#[kani::proof]
fn kani_m38_unsafe_ratchet_never_regresses() {
    let m38_blk: u64 = kani::any();
    let m38_ln: u64 = kani::any();
    let repo_blk: u64 = kani::any();
    let repo_ln: u64 = kani::any();
    let repo_nosaf: u64 = kani::any();
    if check_unsafe_ratchet_containment(m38_blk, m38_ln, repo_blk, repo_ln, repo_nosaf).is_ok() {
        assert!(m38_blk <= M38_UNSAFE_M38_BLOCKS_MAX);
        assert!(m38_ln <= M38_UNSAFE_M38_LINES_MAX);
        assert!(repo_blk <= M38_UNSAFE_BLOCKS_BASELINE);
        assert!(repo_ln <= M38_UNSAFE_LINES_BASELINE);
        assert!(repo_nosaf <= 209);
    }
}

#[kani::proof]
fn kani_m38_scm_rights_fd_conserved() {
    let recv: usize = kani::any();
    let cons: usize = kani::any();
    let closed: usize = kani::any();
    if check_scm_rights_fd_balance(recv, cons, closed).is_ok() {
        assert!(recv <= M38_SCM_RIGHTS_MAX_FDS);
        assert!(cons + closed == recv);
    }
}

#[kani::proof]
fn kani_m38_alsa_widened_ptr_bounded() {
    let ptr: u32 = kani::any();
    let frames: u32 = kani::any();
    let ring: u32 = kani::any();
    if let Ok(next) = check_alsa_ptr_advance_widened(ptr, frames, ring) {
        assert!(ring > 0);
        assert!(next < ring);
    }
}
