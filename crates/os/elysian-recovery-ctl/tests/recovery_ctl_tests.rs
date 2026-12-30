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

#[test]
fn elevation_broker_enforces_least_privilege_ttl_hitl_and_single_use() {
    use elysian_recovery_ctl::{
        ElevationBroker, ElevationError, ElevationRequest, ElevationScope, MAX_ELEVATION_TTL_SECS,
        MAX_NONCE_SLOTS,
    };

    let broker = ElevationBroker::new();

    // Ambient root UID 0 and ambient_root_requested=true are unconditionally denied.
    assert!(broker.arm_hitl().is_ok());
    assert_eq!(
        broker.mint_token(&ElevationRequest {
            caller_uid: 0,
            ambient_root_requested: false,
            scope: ElevationScope::InstallPartitionDisk,
            target: "/dev/nvme-scratch0",
            ttl_secs: 30,
            issued_at_secs: 100,
            hitl_confirmed: true,
        }),
        Err(ElevationError::AmbientRootForbidden)
    );
    assert_eq!(
        broker.mint_token(&ElevationRequest {
            caller_uid: 1000,
            ambient_root_requested: true,
            scope: ElevationScope::InstallPartitionDisk,
            target: "/dev/nvme-scratch0",
            ttl_secs: 30,
            issued_at_secs: 100,
            hitl_confirmed: true,
        }),
        Err(ElevationError::AmbientRootForbidden)
    );

    // Invalid TTL bounds and overflow rejected.
    assert_eq!(
        broker.mint_token(&ElevationRequest {
            caller_uid: 1000,
            ambient_root_requested: false,
            scope: ElevationScope::InstallPartitionDisk,
            target: "/dev/nvme-scratch0",
            ttl_secs: 0,
            issued_at_secs: 100,
            hitl_confirmed: true,
        }),
        Err(ElevationError::InvalidTtl)
    );
    assert_eq!(
        broker.mint_token(&ElevationRequest {
            caller_uid: 1000,
            ambient_root_requested: false,
            scope: ElevationScope::InstallPartitionDisk,
            target: "/dev/nvme-scratch0",
            ttl_secs: MAX_ELEVATION_TTL_SECS + 1,
            issued_at_secs: 100,
            hitl_confirmed: true,
        }),
        Err(ElevationError::InvalidTtl)
    );
    assert_eq!(
        broker.mint_token(&ElevationRequest {
            caller_uid: 1000,
            ambient_root_requested: false,
            scope: ElevationScope::InstallPartitionDisk,
            target: "/dev/nvme-scratch0",
            ttl_secs: 10,
            issued_at_secs: u64::MAX - 5,
            hitl_confirmed: true,
        }),
        Err(ElevationError::InvalidTtl)
    );

    // Valid mint burns the HITL latch; second mint without re-arming fails.
    let token = broker
        .mint_token(&ElevationRequest {
            caller_uid: 1000,
            ambient_root_requested: false,
            scope: ElevationScope::InstallCreateZfsPool,
            target: "scratch",
            ttl_secs: 60,
            issued_at_secs: 100,
            hitl_confirmed: true,
        })
        .expect("mint must succeed");
    assert!(!broker.is_hitl_armed());
    assert_eq!(
        broker.mint_token(&ElevationRequest {
            caller_uid: 1000,
            ambient_root_requested: false,
            scope: ElevationScope::InstallCreateZfsPool,
            target: "scratch",
            ttl_secs: 60,
            issued_at_secs: 100,
            hitl_confirmed: true,
        }),
        Err(ElevationError::HitlNotConfirmed)
    );

    // Caller, scope, target, clock regression, and expiry checks fail closed.
    assert_eq!(
        broker.consume_token(
            &token,
            1001,
            ElevationScope::InstallCreateZfsPool,
            "scratch",
            120
        ),
        Err(ElevationError::CallerMismatch)
    );
    assert_eq!(
        broker.consume_token(
            &token,
            1000,
            ElevationScope::InstallEnrollSecureBoot,
            "scratch",
            120
        ),
        Err(ElevationError::ScopeMismatch)
    );
    assert_eq!(
        broker.consume_token(
            &token,
            1000,
            ElevationScope::InstallCreateZfsPool,
            "rpool",
            120
        ),
        Err(ElevationError::TargetMismatch)
    );
    assert_eq!(
        broker.consume_token(
            &token,
            1000,
            ElevationScope::InstallCreateZfsPool,
            "scratch",
            99
        ),
        Err(ElevationError::TokenExpired)
    );
    assert_eq!(
        broker.consume_token(
            &token,
            1000,
            ElevationScope::InstallCreateZfsPool,
            "scratch",
            160
        ),
        Err(ElevationError::TokenExpired)
    );

    // Exact match succeeds once; replay fails closed.
    assert_eq!(
        broker.consume_token(
            &token,
            1000,
            ElevationScope::InstallCreateZfsPool,
            "scratch",
            159
        ),
        Ok(())
    );
    assert_eq!(
        broker.consume_token(
            &token,
            1000,
            ElevationScope::InstallCreateZfsPool,
            "scratch",
            159
        ),
        Err(ElevationError::NonceReplay)
    );

    // Bounded table capacity enforced.
    for i in 0..MAX_NONCE_SLOTS {
        assert!(broker.arm_hitl().is_ok());
        assert!(
            broker
                .mint_token(&ElevationRequest {
                    caller_uid: 1000,
                    ambient_root_requested: false,
                    scope: ElevationScope::RecoveryReadOnlyImport,
                    target: "rpool",
                    ttl_secs: 60,
                    issued_at_secs: 200 + i as u64,
                    hitl_confirmed: true,
                })
                .is_ok()
        );
    }
    assert!(broker.arm_hitl().is_ok());
    assert_eq!(
        broker.mint_token(&ElevationRequest {
            caller_uid: 1000,
            ambient_root_requested: false,
            scope: ElevationScope::RecoveryReadOnlyImport,
            target: "rpool",
            ttl_secs: 60,
            issued_at_secs: 300,
            hitl_confirmed: true,
        }),
        Err(ElevationError::TableFull)
    );

    // Revocation kill-switch is absorbing.
    broker.revoke_all();
    assert!(broker.is_revoked());
    assert_eq!(broker.arm_hitl(), Err(ElevationError::Revoked));
    assert_eq!(
        broker.consume_token(
            &token,
            1000,
            ElevationScope::InstallCreateZfsPool,
            "scratch",
            120
        ),
        Err(ElevationError::Revoked)
    );
}
