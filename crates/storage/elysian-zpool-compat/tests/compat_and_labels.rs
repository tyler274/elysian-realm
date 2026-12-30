//! Comprehensive host & Miri tests for `elysian-zpool-compat`.

use elysian_zpool_compat::{
    ALL_KNOWN_FEATURES, CYRENE_AGENTS_FEATURES, CYRENE_AGENTS_PROFILE, CYRENE_RPOOL_FEATURES,
    CYRENE_RPOOL_PROFILE, ExistingPoolDetection, FOR_WRITE_GATE_MASK, FeatureBitmask, FeatureId,
    InstallerTargetDecision, MountAccess, MountDeniedReason, MountSafetyPolicy, PoolLockState,
    UBERBLOCK_MAGIC, UBERBLOCK_SIZE, VDEV_LABEL_SIZE, VDEV_NVLIST_OFFSET, VDEV_UBERBLOCK_OFFSET,
    detect_existing_zpool, detect_existing_zpool_in_uberblock_ring, evaluate_installer_target,
    find_feature_by_name, parse_uberblock_at,
};

fn write_uberblock(buf: &mut [u8], offset: usize, le: bool, version: u64, txg: u64, ts: u64) {
    let enc = |v: u64| if le { v.to_le_bytes() } else { v.to_be_bytes() };
    buf[offset..offset + 8].copy_from_slice(&enc(UBERBLOCK_MAGIC));
    buf[offset + 8..offset + 16].copy_from_slice(&enc(version));
    buf[offset + 16..offset + 24].copy_from_slice(&enc(txg));
    buf[offset + 32..offset + 40].copy_from_slice(&enc(ts));
    buf[offset + 40..offset + 48].copy_from_slice(&enc(0x0001_0002_0003_0004));
}

#[test]
fn feature_registry_matches_cyrene_agents_18_and_rpool_19() {
    assert_eq!(ALL_KNOWN_FEATURES.len(), 19);
    assert_eq!(CYRENE_AGENTS_FEATURES.len(), 18);
    assert_eq!(CYRENE_RPOOL_FEATURES.len(), 19);
    assert_eq!(CYRENE_AGENTS_PROFILE.active_features.count(), 18);
    assert_eq!(CYRENE_RPOOL_PROFILE.active_features.count(), 19);
    assert!(
        !CYRENE_AGENTS_PROFILE
            .active_features
            .contains(FeatureId::LargeDnode)
    );
    assert!(
        CYRENE_RPOOL_PROFILE
            .active_features
            .contains(FeatureId::LargeDnode)
    );
    assert_eq!(FOR_WRITE_GATE_MASK.count_ones(), 8);

    // Confirm short name, feature@ prefix, and GUID lookup.
    assert_eq!(
        find_feature_by_name("block_cloning").map(|f| f.id),
        Some(FeatureId::BlockCloning)
    );
    assert_eq!(
        find_feature_by_name("feature@block_cloning_endian").map(|f| f.guid),
        Some("com.truenas:block_cloning_endian")
    );
    assert_eq!(
        find_feature_by_name("com.klarasystems:vdev_zaps_v2").map(|f| f.id),
        Some(FeatureId::VdevZapsV2)
    );
    assert_eq!(
        find_feature_by_name("org.openzfs:zilsaxattr").map(|f| f.read_only_compatible),
        Some(true)
    );
    assert_eq!(
        find_feature_by_name("com.delphix:head_errlog").map(|f| f.read_only_compatible),
        Some(false)
    );
    assert!(find_feature_by_name("org.example:future_feature").is_none());
}

#[test]
fn agents_and_rpool_fail_closed_to_read_only() {
    let policy = MountSafetyPolicy::elysia_default();

    let agents_names = [
        "empty_bpobj",
        "lz4_compress",
        "spacemap_histogram",
        "enabled_txg",
        "hole_birth",
        "extensible_dataset",
        "embedded_data",
        "userobj_accounting",
        "encryption",
        "project_quota",
        "spacemap_v2",
        "log_spacemap",
        "zstd_compress",
        "zilsaxattr",
        "head_errlog",
        "block_cloning",
        "vdev_zaps_v2",
        "block_cloning_endian",
    ];
    let agents_dec = policy.evaluate_named(agents_names);
    assert_eq!(agents_dec.access, MountAccess::ReadOnlyOnly);
    assert_eq!(agents_dec.blocking_write_mask.count(), 7);
    assert!(agents_dec.authorize_mount(false).is_ok());
    assert!(matches!(
        agents_dec.authorize_mount(true),
        Err(MountDeniedReason::WriteParityMissing { .. })
    ));

    let rpool_dec = policy.evaluate(CYRENE_RPOOL_PROFILE.active_features, 0);
    assert_eq!(rpool_dec.access, MountAccess::ReadOnlyOnly);
    assert_eq!(rpool_dec.blocking_write_mask.0, FOR_WRITE_GATE_MASK);
    assert_eq!(rpool_dec.blocking_write_mask.count(), 8);
    assert!(rpool_dec.authorize_mount(false).is_ok());
    assert!(matches!(
        rpool_dec.authorize_mount(true),
        Err(MountDeniedReason::WriteParityMissing { .. })
    ));
}

#[test]
fn each_for_write_feature_individually_blocks_rw() {
    let policy = MountSafetyPolicy::elysia_default();
    let gated = [
        FeatureId::BlockCloning,
        FeatureId::BlockCloningEndian,
        FeatureId::Zilsaxattr,
        FeatureId::LogSpacemap,
        FeatureId::LargeDnode,
        FeatureId::VdevZapsV2,
        FeatureId::HeadErrlog,
        FeatureId::Encryption,
    ];
    for id in gated {
        let dec = policy.evaluate(FeatureBitmask(id.bit()), 0);
        assert_eq!(dec.access, MountAccess::ReadOnlyOnly, "{id:?}");
        assert!(dec.authorize_mount(true).is_err(), "{id:?}");
    }

    // Core-only subset grants RW.
    let core_only = FeatureBitmask::from_slice(&[
        FeatureId::EmptyBpobj,
        FeatureId::Lz4Compress,
        FeatureId::SpacemapHistogram,
        FeatureId::EnabledTxg,
        FeatureId::HoleBirth,
        FeatureId::ExtensibleDataset,
        FeatureId::EmbeddedData,
        FeatureId::UserobjAccounting,
        FeatureId::ProjectQuota,
        FeatureId::SpacemapV2,
        FeatureId::ZstdCompress,
    ]);
    let ok = policy.evaluate(core_only, 0);
    assert_eq!(ok.access, MountAccess::ReadWriteAllowed);
    assert!(ok.authorize_mount(true).is_ok());
}

#[test]
fn unknown_feature_refuses_both_ro_and_rw() {
    let policy = MountSafetyPolicy::elysia_default();
    let dec = policy.evaluate_named(["empty_bpobj", "org.openzfs:brand_new_2027"]);
    assert_eq!(dec.access, MountAccess::Refused);
    assert_eq!(dec.unknown_active_count, 1);
    assert!(matches!(
        dec.authorize_mount(false),
        Err(MountDeniedReason::UnknownActiveFeatures { count: 1 })
    ));
    assert!(matches!(
        dec.authorize_mount(true),
        Err(MountDeniedReason::UnknownActiveFeatures { count: 1 })
    ));
}

#[test]
fn uberblock_and_label_fingerprinting_locks_existing_pools() {
    // Clean disk stays unclaimed.
    let mut disk = vec![0u8; 4 * VDEV_LABEL_SIZE];
    let clean = detect_existing_zpool(&disk);
    assert_eq!(clean, ExistingPoolDetection::Clean);
    assert_eq!(clean.lock_state(), PoolLockState::Unclaimed);
    assert_eq!(
        evaluate_installer_target(&clean, false),
        InstallerTargetDecision::RequireScratchAck
    );
    assert_eq!(
        evaluate_installer_target(&clean, true),
        InstallerTargetDecision::AllowScratch
    );

    // Plant two LE uberblocks in L0 and verify highest TXG wins.
    write_uberblock(
        &mut disk,
        VDEV_UBERBLOCK_OFFSET,
        true,
        5000,
        42,
        1_700_000_000,
    );
    write_uberblock(
        &mut disk,
        VDEV_UBERBLOCK_OFFSET + 4 * UBERBLOCK_SIZE,
        true,
        5000,
        99,
        1_700_000_123,
    );
    let det_l0 = detect_existing_zpool(&disk);
    assert!(det_l0.is_locked());
    assert_eq!(det_l0.lock_state(), PoolLockState::LockedExistingPool);
    assert_eq!(
        evaluate_installer_target(&det_l0, true),
        InstallerTargetDecision::RefuseLockedPool
    );
    match det_l0 {
        ExistingPoolDetection::Detected {
            uberblock: Some(ub),
            matched_label_index,
            ..
        } => {
            assert_eq!(matched_label_index, 0);
            assert!(ub.endian_le);
            assert_eq!(ub.version, 5000);
            assert_eq!(ub.txg, 99);
            assert!(ub.rootbp_present);
        }
        _ => panic!("expected L0 uberblock detection"),
    }

    // Clear L0 and plant big-endian uberblock in tail L3.
    disk.fill(0);
    let l3_ub = 3 * VDEV_LABEL_SIZE + VDEV_UBERBLOCK_OFFSET + UBERBLOCK_SIZE;
    write_uberblock(&mut disk, l3_ub, false, 5000, 777, 1_700_000_999);
    let det_l3 = detect_existing_zpool(&disk);
    assert!(det_l3.is_locked());
    match det_l3 {
        ExistingPoolDetection::Detected {
            uberblock: Some(ub),
            matched_label_index,
            ..
        } => {
            assert_eq!(matched_label_index, 3);
            assert!(!ub.endian_le);
            assert_eq!(ub.txg, 777);
        }
        _ => panic!("expected L3 big-endian uberblock detection"),
    }

    // Clear uberblocks and plant XDR nvlist signature in L1 only (partial-label anti-clobber).
    disk.fill(0);
    let nv = VDEV_LABEL_SIZE + VDEV_NVLIST_OFFSET;
    disk[nv..nv + 4].copy_from_slice(&[1, 1, 0, 0]);
    disk[nv + 16..nv + 25].copy_from_slice(b"pool_guid");
    disk[nv + 40..nv + 44].copy_from_slice(b"name");
    disk[nv + 64..nv + 71].copy_from_slice(b"version");
    let det_nv = detect_existing_zpool(&disk);
    assert!(det_nv.is_locked());
    assert_eq!(
        evaluate_installer_target(&det_nv, true),
        InstallerTargetDecision::RefuseLockedPool
    );
    match det_nv {
        ExistingPoolDetection::Detected {
            nvlist: Some(n),
            matched_label_index,
            ..
        } => {
            assert_eq!(matched_label_index, 1);
            assert!(n.has_xdr_header && n.endian_le && n.has_pool_guid_key && n.has_name_key);
        }
        _ => panic!("expected L1 nvlist detection"),
    }

    // Reject invalid version / zero txg / short slices cleanly.
    let mut bad = [0u8; 64];
    write_uberblock(&mut bad, 0, true, 0, 10, 0);
    assert!(parse_uberblock_at(&bad).is_none());
    write_uberblock(&mut bad, 0, true, 5001, 10, 0);
    assert!(parse_uberblock_at(&bad).is_none());
    write_uberblock(&mut bad, 0, true, 5000, 0, 0);
    assert!(parse_uberblock_at(&bad).is_none());
    assert!(parse_uberblock_at(&bad[..16]).is_none());
    assert!(detect_existing_zpool_in_uberblock_ring(&bad).is_none());
}

#[test]
fn w74j_for_write_gate_is_hard_floor_and_import_matrix_fails_closed() {
    // Even if a caller misconfigures verified_rw_mask = u32::MAX, FOR_WRITE_GATE_MASK
    // must still unconditionally block ReadWriteAllowed.
    let lax_policy = MountSafetyPolicy {
        verified_rw_mask: FeatureBitmask(u32::MAX),
        verified_ro_mask: FeatureBitmask(u32::MAX),
    };
    let dec = lax_policy.evaluate(FeatureBitmask(FeatureId::BlockCloning.bit()), 0);
    assert_eq!(dec.access, MountAccess::ReadOnlyOnly);
    assert!(dec.authorize_mount(true).is_err());

    let default_policy = MountSafetyPolicy::elysia_default();
    assert!(matches!(
        default_policy.check_import_matrix(["org.openzfs:unknown_future"], true),
        Err(MountDeniedReason::UnknownActiveFeatures { count: 1 })
    ));
    assert!(
        default_policy
            .check_import_matrix(["empty_bpobj", "lz4_compress"], true)
            .is_ok()
    );
}
