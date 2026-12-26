//! Zero-assumption Kani harnesses for `elysian-cutover-preflight`.

use crate::policy::{
    BootNextPlan, MAX_BOOT_SLOT, MAX_CUTOVER_EPOCH, MAX_ZFS_GEN, SecureBootState, ZfsRollbackState,
    check_bootnext, check_secure_boot, check_zfs_rollback, pack_cutover_word, unpack_cutover_word,
};

#[kani::proof]
fn kani_cutover_word_roundtrip() {
    let faulted: bool = kani::any();
    let epoch: u64 = kani::any();
    let clamped = if epoch > MAX_CUTOVER_EPOCH {
        MAX_CUTOVER_EPOCH
    } else {
        epoch
    };
    let word = pack_cutover_word(faulted, epoch);
    let (f2, e2) = unpack_cutover_word(word);
    assert_eq!(f2, faulted);
    assert_eq!(e2, clamped);
}

#[kani::proof]
fn kani_bootnext_fail_closed() {
    let plan = BootNextPlan {
        target_slot: kani::any(),
        fallback_slot: kani::any(),
        single_shot: kani::any(),
        boot_order_preserves_fallback: kani::any(),
        dry_run: kani::any(),
    };
    if check_bootnext(plan).is_ok() {
        assert!(plan.dry_run);
        assert!(plan.single_shot);
        assert!(plan.boot_order_preserves_fallback);
        assert!(plan.target_slot <= MAX_BOOT_SLOT);
        assert!(plan.fallback_slot <= MAX_BOOT_SLOT);
        assert_ne!(plan.target_slot, plan.fallback_slot);
    }
}

#[kani::proof]
fn kani_secure_boot_and_zfs_fail_closed() {
    let sb = SecureBootState {
        pk_enrolled: kani::any(),
        kek_enrolled: kani::any(),
        db_enrolled: kani::any(),
        uki_signed: kani::any(),
        tpm2_quote_valid: kani::any(),
        pcr_policy_bound: kani::any(),
    };
    if check_secure_boot(sb).is_ok() {
        assert!(sb.pk_enrolled && sb.kek_enrolled && sb.db_enrolled);
        assert!(sb.uki_signed && sb.tpm2_quote_valid && sb.pcr_policy_bound);
    }
    let zfs = ZfsRollbackState {
        active_gen: kani::any(),
        target_gen: kani::any(),
        rollback_snapshot_present: kani::any(),
        ashift_12: kani::any(),
    };
    if check_zfs_rollback(zfs).is_ok() {
        assert!(zfs.ashift_12 && zfs.rollback_snapshot_present);
        assert!(
            zfs.active_gen > 0
                && zfs.active_gen <= MAX_ZFS_GEN
                && zfs.target_gen > 0
                && zfs.target_gen <= MAX_ZFS_GEN
        );
        assert_ne!(zfs.active_gen, zfs.target_gen);
    }
}
