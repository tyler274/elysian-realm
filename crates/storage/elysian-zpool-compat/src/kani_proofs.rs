//! Fast, zero-`kani::assume` bounded model-checking proofs for `elysian-zpool-compat`.

use crate::{
    CYRENE_AGENTS_PROFILE, CYRENE_RPOOL_PROFILE, ExistingPoolDetection, FOR_WRITE_GATE_MASK,
    FeatureBitmask, InstallerTargetDecision, MountAccess, MountSafetyPolicy, PoolLockState,
    UBERBLOCK_MAGIC, evaluate_installer_target, parse_uberblock_at,
};

#[kani::proof]
fn proof_for_write_feature_always_refuses_rw() {
    let raw_mask: u32 = kani::any();
    let policy = MountSafetyPolicy::elysia_default();
    let decision = policy.evaluate(FeatureBitmask(raw_mask), 0);
    if (raw_mask & FOR_WRITE_GATE_MASK) != 0 {
        assert_ne!(decision.access, MountAccess::ReadWriteAllowed);
        assert!(decision.authorize_mount(true).is_err());
    }
}

#[kani::proof]
fn proof_unknown_active_feature_always_refuses_mount() {
    let raw_mask: u32 = kani::any();
    let unknown_raw: u8 = kani::any();
    let unknown_count = (unknown_raw as u32) | 1;
    let policy = MountSafetyPolicy::elysia_default();
    let decision = policy.evaluate(FeatureBitmask(raw_mask), unknown_count);
    assert_eq!(decision.access, MountAccess::Refused);
    assert!(decision.authorize_mount(false).is_err());
    assert!(decision.authorize_mount(true).is_err());
}

#[kani::proof]
fn proof_cyrene_agents_and_rpool_are_read_only_only() {
    let policy = MountSafetyPolicy::elysia_default();

    let agents = policy.evaluate(CYRENE_AGENTS_PROFILE.active_features, 0);
    assert_eq!(agents.access, MountAccess::ReadOnlyOnly);
    assert!(agents.authorize_mount(false).is_ok());
    assert!(agents.authorize_mount(true).is_err());

    let rpool = policy.evaluate(CYRENE_RPOOL_PROFILE.active_features, 0);
    assert_eq!(rpool.access, MountAccess::ReadOnlyOnly);
    assert!(rpool.authorize_mount(false).is_ok());
    assert!(rpool.authorize_mount(true).is_err());
}

#[kani::proof]
fn proof_locked_pool_never_allowed_for_installer_write() {
    let explicit_ack: bool = kani::any();
    let label_idx: u8 = kani::any();
    let detected = ExistingPoolDetection::Detected {
        lock: PoolLockState::LockedExistingPool,
        uberblock: None,
        nvlist: None,
        matched_label_index: label_idx,
    };
    assert_eq!(
        evaluate_installer_target(&detected, explicit_ack),
        InstallerTargetDecision::RefuseLockedPool
    );
}

#[kani::proof]
fn proof_uberblock_parser_total_and_anti_clobber() {
    let mut slot = [0u8; 48];
    let endian_le: bool = kani::any();
    let version = (kani::any::<u16>() as u64 % 5000) + 1;
    let txg = (kani::any::<u16>() as u64) + 1;

    let encode = |v: u64| {
        if endian_le {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        }
    };
    slot[0..8].copy_from_slice(&encode(UBERBLOCK_MAGIC));
    slot[8..16].copy_from_slice(&encode(version));
    slot[16..24].copy_from_slice(&encode(txg));

    let parsed = parse_uberblock_at(&slot).expect("valid uberblock must parse");
    assert_eq!(parsed.endian_le, endian_le);
    assert_eq!(parsed.version, version);
    assert_eq!(parsed.txg, txg);

    // Zeroed magic must never produce a false positive.
    slot[0] ^= 0xff;
    assert!(parse_uberblock_at(&slot).is_none());
}
