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
