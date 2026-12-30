//! Host and Miri integration tests for `elysian-cutover-preflight`.

use elysian_cutover_preflight::policy::{
    AtomicCutoverLatch, BootNextPlan, DeviceProfile, PreflightError, SecureBootState,
    THREE_DEVICE_MATRIX, ZfsRollbackState, evaluate_preflight, is_pool_allowed,
};

fn good_sb() -> SecureBootState {
    SecureBootState {
        pk_enrolled: true,
        kek_enrolled: true,
        db_enrolled: true,
        uki_signed: true,
        tpm2_quote_valid: true,
        pcr_policy_bound: true,
    }
}

fn good_bootnext() -> BootNextPlan {
    BootNextPlan {
        target_slot: 2,
        fallback_slot: 1,
        single_shot: true,
        boot_order_preserves_fallback: true,
        dry_run: true,
    }
}

fn good_zfs() -> ZfsRollbackState {
    ZfsRollbackState {
        active_gen: 10,
        target_gen: 11,
        rollback_snapshot_present: true,
        ashift_12: true,
    }
}

#[test]
fn three_device_matrix_ready_in_dry_run_only() {
    assert_eq!(THREE_DEVICE_MATRIX.len(), 3);
    let latch = AtomicCutoverLatch::new();
    for profile in [
        DeviceProfile::CyreneDesktop,
        DeviceProfile::Laptop,
        DeviceProfile::Arm64Tablet,
    ] {
        let verdict = evaluate_preflight(
            profile,
            "elysia_l1_root",
            good_sb(),
            good_bootnext(),
            good_zfs(),
            &latch,
        )
        .expect("preflight ready");
        assert_eq!(verdict.profile, profile);
        assert!(verdict.dry_run_ready);
        assert!(verdict.hardware_cutover_blocked);
    }
}

#[test]
fn denylist_secure_boot_bootnext_and_zfs_fail_closed() {
    let latch = AtomicCutoverLatch::new();

    let mut non_dry = good_bootnext();
    non_dry.dry_run = false;
    assert_eq!(
        evaluate_preflight(
            DeviceProfile::CyreneDesktop,
            "elysia_l1_root",
            good_sb(),
            non_dry,
            good_zfs(),
            &latch
        ),
        Err(PreflightError::MutationForbidden)
    );

    let mut same_slot = good_bootnext();
    same_slot.target_slot = same_slot.fallback_slot;
    assert_eq!(
        evaluate_preflight(
            DeviceProfile::Laptop,
            "elysia_l1_root",
            good_sb(),
            same_slot,
            good_zfs(),
            &latch
        ),
        Err(PreflightError::UnsafeBootNext)
    );

    for bad_pool in [
        "rpool",
        "RPOOL",
        "RPool_copy",
        "rpool_copy",
        "x/boot",
        "x/BOOT",
        "x/dev",
        "../bad",
        "",
    ] {
        assert!(!is_pool_allowed(bad_pool));
        assert_eq!(
            evaluate_preflight(
                DeviceProfile::Arm64Tablet,
                bad_pool,
                good_sb(),
                good_bootnext(),
                good_zfs(),
                &latch
            ),
            Err(PreflightError::DenylistedPool)
        );
    }

    let mut no_uki = good_sb();
    no_uki.uki_signed = false;
    assert_eq!(
        evaluate_preflight(
            DeviceProfile::CyreneDesktop,
            "elysia_l1_root",
            no_uki,
            good_bootnext(),
            good_zfs(),
            &latch
        ),
        Err(PreflightError::UnsignedUki)
    );

    let mut no_tpm = good_sb();
    no_tpm.pcr_policy_bound = false;
    assert_eq!(
        evaluate_preflight(
            DeviceProfile::CyreneDesktop,
            "elysia_l1_root",
            no_tpm,
            good_bootnext(),
            good_zfs(),
            &latch
        ),
        Err(PreflightError::InvalidTpm2Quote)
    );

    let mut no_snap = good_zfs();
    no_snap.rollback_snapshot_present = false;
    assert_eq!(
        evaluate_preflight(
            DeviceProfile::CyreneDesktop,
            "elysia_l1_root",
            good_sb(),
            good_bootnext(),
            no_snap,
            &latch
        ),
        Err(PreflightError::UnsafeZfsRollback)
    );

    let mut bad_ashift = good_zfs();
    bad_ashift.ashift_12 = false;
    assert_eq!(
        evaluate_preflight(
            DeviceProfile::CyreneDesktop,
            "elysia_l1_root",
            good_sb(),
            good_bootnext(),
            bad_ashift,
            &latch
        ),
        Err(PreflightError::InvalidAshift)
    );

    let mut huge_active = good_zfs();
    huge_active.active_gen = elysian_cutover_preflight::policy::MAX_ZFS_GEN + 1;
    assert_eq!(
        evaluate_preflight(
            DeviceProfile::CyreneDesktop,
            "elysia_l1_root",
            good_sb(),
            good_bootnext(),
            huge_active,
            &latch
        ),
        Err(PreflightError::UnsafeZfsRollback)
    );
}

#[test]
fn absorbing_cutover_latch_blocks_all_future_preflights() {
    let latch = AtomicCutoverLatch::new();
    latch.latch_fault();
    let ep = latch.bump_epoch();
    assert!(latch.snapshot().0);
    assert!(ep >= 2);
    assert_eq!(
        evaluate_preflight(
            DeviceProfile::CyreneDesktop,
            "elysia_l1_root",
            good_sb(),
            good_bootnext(),
            good_zfs(),
            &latch
        ),
        Err(PreflightError::LatchFaulted)
    );
}
