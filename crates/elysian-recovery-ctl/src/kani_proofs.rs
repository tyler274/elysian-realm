//! Zero-`kani::assume` formal proofs for `elysian-recovery-ctl` (`DAB-738`).

use crate::planner::DisasterScenario;
use crate::policy::{OperationMode, PolicyError, RepairAction, check_authorization, is_mutating};

#[kani::proof]
#[kani::unwind(20)]
fn kani_readonly_mode_never_authorizes_mutation() {
    let variant: u8 = kani::any();
    let pool = if kani::any::<bool>() {
        "rpool"
    } else if kani::any::<bool>() {
        "agents"
    } else {
        "scratch"
    };

    let action = match variant % 6 {
        0 => RepairAction::UnlockEncryptedPool {
            pool,
            key_file: "/run/recovery/key",
        },
        1 => RepairAction::ImportForRepair {
            pool,
            altroot: "/mnt",
        },
        2 => RepairAction::RollbackDataset {
            dataset: "rpool/nixos/root",
            snapshot: "pre-rebuild-1",
        },
        3 => RepairAction::MountEspRepair {
            device: "/dev/disk/by-label/EFI",
            mountpoint: "/mnt/boot",
        },
        4 => RepairAction::RepairFilesystem {
            device: "/dev/disk/by-label/EFI",
        },
        _ => RepairAction::DestroyPool { pool },
    };

    let res = check_authorization(OperationMode::ReadOnlyForensic, &action);
    assert!(res.is_err());
}

#[kani::proof]
#[kani::unwind(20)]
fn kani_protected_pool_requires_double_confirmation() {
    let confirm_mutating: bool = kani::any();
    let confirm_protected: bool = kani::any();
    let right_name: bool = kani::any();
    let is_agents: bool = kani::any();

    let pool = if is_agents { "agents" } else { "rpool" };
    let typed = if right_name {
        Some(pool)
    } else {
        Some("wrong")
    };

    let mode = OperationMode::Repair {
        confirm_mutating,
        confirm_protected,
        typed_pool_name: typed,
    };

    let action = RepairAction::ImportForRepair {
        pool,
        altroot: "/mnt",
    };
    let res = check_authorization(mode, &action);

    if confirm_mutating && confirm_protected && right_name {
        assert!(res.is_ok());
    } else {
        assert!(res.is_err());
    }
}

#[kani::proof]
#[kani::unwind(20)]
fn kani_protected_pool_destroy_unconditionally_denied() {
    let confirm_mutating: bool = kani::any();
    let confirm_protected: bool = kani::any();
    let is_agents: bool = kani::any();
    let pool = if is_agents { "agents" } else { "rpool" };

    let mode = OperationMode::Repair {
        confirm_mutating,
        confirm_protected,
        typed_pool_name: Some(pool),
    };

    let action = RepairAction::DestroyPool { pool };
    assert_eq!(
        check_authorization(mode, &action),
        Err(PolicyError::ProtectedPoolDestroyDenied)
    );
}

#[kani::proof]
#[kani::unwind(20)]
fn kani_forensic_actions_always_allowed_readonly() {
    let idx: u8 = kani::any();
    let action = match idx % 5 {
        0 => RepairAction::ListPools,
        1 => RepairAction::ImportReadOnly {
            pool: "rpool",
            altroot: "/mnt",
        },
        2 => RepairAction::InspectZdb { pool: "rpool" },
        3 => RepairAction::InspectEfiBootEntries,
        _ => RepairAction::InspectSecureBootStatus,
    };
    assert!(!is_mutating(&action));
    assert!(check_authorization(OperationMode::ReadOnlyForensic, &action).is_ok());

    let scenario_idx: u8 = kani::any();
    let _scenario = match scenario_idx % 4 {
        0 => DisasterScenario::BrokenInitrd,
        1 => DisasterScenario::FailedZfsRollback,
        2 => DisasterScenario::LockedEncryptedPool,
        _ => DisasterScenario::CorruptedEfiBls,
    };
}

#[kani::proof]
fn kani_elevation_ambient_root_and_ttl_fail_closed() {
    let caller_uid: u32 = kani::any();
    let ambient_root_requested: bool = kani::any();
    let hitl_confirmed: bool = kani::any();
    let ttl_secs: u64 = kani::any();
    let issued_at_secs: u64 = kani::any();
    let now_secs: u64 = kani::any();

    let res = crate::elevation::pure_check_token_policy(
        caller_uid,
        ambient_root_requested,
        hitl_confirmed,
        ttl_secs,
        issued_at_secs,
        now_secs,
    );

    if caller_uid == 0 || ambient_root_requested {
        assert_eq!(
            res,
            Err(crate::elevation::ElevationError::AmbientRootForbidden)
        );
        return;
    }
    if !hitl_confirmed {
        assert_eq!(res, Err(crate::elevation::ElevationError::HitlNotConfirmed));
        return;
    }
    if ttl_secs == 0 || ttl_secs > crate::elevation::MAX_ELEVATION_TTL_SECS {
        assert_eq!(res, Err(crate::elevation::ElevationError::InvalidTtl));
        return;
    }
    match issued_at_secs.checked_add(ttl_secs) {
        None => assert_eq!(res, Err(crate::elevation::ElevationError::InvalidTtl)),
        Some(expires_at) => {
            if now_secs < issued_at_secs || now_secs >= expires_at {
                assert_eq!(res, Err(crate::elevation::ElevationError::TokenExpired));
            } else {
                assert_eq!(res, Ok(expires_at));
            }
        }
    }
}

#[kani::proof]
#[kani::unwind(20)]
fn kani_elevation_token_single_use_and_scope_bound() {
    use crate::elevation::{ElevationBroker, ElevationError, ElevationRequest, ElevationScope};

    let broker = ElevationBroker::new();
    let caller_uid: u32 = kani::any();
    let other_uid: u32 = kani::any();
    let scope_a_idx: u8 = kani::any();
    let scope_b_idx: u8 = kani::any();
    let now_secs: u64 = kani::any();

    let pick_scope = |i: u8| match i % 7 {
        0 => ElevationScope::InstallPartitionDisk,
        1 => ElevationScope::InstallCreateZfsPool,
        2 => ElevationScope::InstallEnrollSecureBoot,
        3 => ElevationScope::InstallConfigureMirror,
        4 => ElevationScope::RecoveryReadOnlyImport,
        5 => ElevationScope::RecoveryRepairAction,
        _ => ElevationScope::RecoveryUnlockPool,
    };

    if caller_uid == 0 {
        assert_eq!(
            broker.mint_token(&ElevationRequest {
                caller_uid,
                ambient_root_requested: false,
                scope: pick_scope(scope_a_idx),
                target: "scratch",
                ttl_secs: 60,
                issued_at_secs: 100,
                hitl_confirmed: true,
            }),
            Err(ElevationError::AmbientRootForbidden)
        );
        return;
    }

    let scope_a = pick_scope(scope_a_idx);
    let scope_b = pick_scope(scope_b_idx);
    assert!(broker.arm_hitl().is_ok());
    let token = broker
        .mint_token(&ElevationRequest {
            caller_uid,
            ambient_root_requested: false,
            scope: scope_a,
            target: "scratch",
            ttl_secs: 60,
            issued_at_secs: 100,
            hitl_confirmed: true,
        })
        .expect("valid request with armed HITL must mint");

    let res = broker.consume_token(&token, other_uid, scope_b, "scratch", now_secs);
    if other_uid == 0 {
        assert_eq!(res, Err(ElevationError::AmbientRootForbidden));
    } else if other_uid != caller_uid {
        assert_eq!(res, Err(ElevationError::CallerMismatch));
    } else if scope_b != scope_a {
        assert_eq!(res, Err(ElevationError::ScopeMismatch));
    } else if !(100..160).contains(&now_secs) {
        assert_eq!(res, Err(ElevationError::TokenExpired));
    } else {
        assert_eq!(res, Ok(()));
        // Second consume on same token must ALWAYS replay-fail.
        assert_eq!(
            broker.consume_token(&token, other_uid, scope_b, "scratch", now_secs),
            Err(ElevationError::NonceReplay)
        );
    }
}
