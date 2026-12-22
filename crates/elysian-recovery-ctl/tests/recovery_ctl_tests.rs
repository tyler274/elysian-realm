//! Unit and integration tests for `elysian-recovery-ctl` (`DAB-738`).

use elysian_recovery_ctl::{
    Binary, DisasterScenario, OperationMode, PolicyError, RepairAction, authorize_action,
    build_recovery_plan, is_protected_pool, validate_identifier, validate_mount_path,
};

#[test]
fn readonly_mode_allows_forensics_and_blocks_all_mutations() {
    let ok = authorize_action(
        OperationMode::ReadOnlyForensic,
        RepairAction::ImportReadOnly {
            pool: "rpool",
            altroot: "/mnt",
        },
    )
    .expect("read-only import must be allowed");
    assert_eq!(ok.binary, Binary::Zpool);
    assert!(!ok.mutating && !ok.destructive);
    assert!(ok.args.contains(&"readonly=on".to_string()));

    for action in [
        RepairAction::ImportForRepair {
            pool: "rpool",
            altroot: "/mnt",
        },
        RepairAction::UnlockEncryptedPool {
            pool: "rpool",
            key_file: "/run/recovery/rpool.key",
        },
        RepairAction::RollbackDataset {
            dataset: "rpool/nixos/root",
            snapshot: "pre-rebuild-1",
        },
        RepairAction::MountEspRepair {
            device: "/dev/disk/by-label/EFI",
            mountpoint: "/mnt/boot",
        },
        RepairAction::RepairFilesystem {
            device: "/dev/disk/by-label/EFI",
        },
    ] {
        assert_eq!(
            authorize_action(OperationMode::ReadOnlyForensic, action),
            Err(PolicyError::ReadOnlyModeViolation)
        );
    }
}

#[test]
fn protected_pools_require_double_confirmation_and_forbid_destroy() {
    assert!(is_protected_pool("agents"));
    assert!(is_protected_pool("rpool"));
    assert!(!is_protected_pool("scratch"));

    // Missing protected flag or wrong typed pool name fails closed.
    assert_eq!(
        authorize_action(
            OperationMode::Repair {
                confirm_mutating: true,
                confirm_protected: false,
                typed_pool_name: Some("rpool"),
            },
            RepairAction::ImportForRepair {
                pool: "rpool",
                altroot: "/mnt",
            }
        ),
        Err(PolicyError::ProtectedPoolConfirmationRequired)
    );
    assert_eq!(
        authorize_action(
            OperationMode::Repair {
                confirm_mutating: true,
                confirm_protected: true,
                typed_pool_name: Some("wrong"),
            },
            RepairAction::ImportForRepair {
                pool: "rpool",
                altroot: "/mnt",
            }
        ),
        Err(PolicyError::ProtectedPoolConfirmationRequired)
    );

    // Full double-confirmation succeeds for guided repair, NEVER for DestroyPool.
    let repair_mode = OperationMode::Repair {
        confirm_mutating: true,
        confirm_protected: true,
        typed_pool_name: Some("rpool"),
    };
    assert!(
        authorize_action(
            repair_mode,
            RepairAction::ImportForRepair {
                pool: "rpool",
                altroot: "/mnt",
            }
        )
        .is_ok()
    );
    assert_eq!(
        authorize_action(repair_mode, RepairAction::DestroyPool { pool: "rpool" }),
        Err(PolicyError::ProtectedPoolDestroyDenied)
    );
    assert_eq!(
        authorize_action(
            OperationMode::Repair {
                confirm_mutating: true,
                confirm_protected: true,
                typed_pool_name: Some("agents"),
            },
            RepairAction::DestroyPool { pool: "agents" }
        ),
        Err(PolicyError::ProtectedPoolDestroyDenied)
    );
}

#[test]
fn injection_and_traversal_rejected() {
    assert!(validate_identifier("rpool;rm -rf /").is_err());
    assert!(validate_identifier("rpool/../evil").is_err());
    assert!(validate_identifier("").is_err());
    assert!(validate_mount_path("relative/path").is_err());
    assert!(validate_mount_path("/mnt/../etc").is_err());
    assert!(validate_mount_path("/mnt/bad path").is_err());
    assert!(validate_identifier("rpool/nixos/root").is_ok());
    assert!(validate_mount_path("/mnt/boot").is_ok());
}

#[test]
fn all_four_scenarios_are_forensic_first() {
    for scenario in [
        DisasterScenario::BrokenInitrd,
        DisasterScenario::FailedZfsRollback,
        DisasterScenario::LockedEncryptedPool,
        DisasterScenario::CorruptedEfiBls,
    ] {
        let ro = build_recovery_plan(scenario, "rpool", "/mnt", OperationMode::ReadOnlyForensic);
        assert!(ro.is_forensic_first());
        assert!(!ro.steps.is_empty());
        assert!(ro.steps.iter().all(|s| !s.mutating));

        let rw = build_recovery_plan(
            scenario,
            "rpool",
            "/mnt",
            OperationMode::Repair {
                confirm_mutating: true,
                confirm_protected: true,
                typed_pool_name: Some("rpool"),
            },
        );
        assert!(rw.is_forensic_first());
        assert!(rw.steps.iter().any(|s| s.mutating));
    }
}
