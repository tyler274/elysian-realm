//! Guided read-only-first recovery playbooks for common boot/ZFS failures.

use crate::policy::{OperationMode, RepairAction, authorize_action, is_mutating};

/// Supported disaster-recovery scenarios.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DisasterScenario {
    /// Primary generation initrd is corrupt, truncated, or missing.
    BrokenInitrd,
    /// A recent ZFS rollback failed or left a generation unbootable.
    FailedZfsRollback,
    /// Encrypted ZFS root pool is locked or requires key reload.
    LockedEncryptedPool,
    /// Corrupted UEFI NVRAM boot entries or BLS loader configuration.
    CorruptedEfiBls,
}

impl DisasterScenario {
    /// Parse a CLI scenario slug.
    #[must_use]
    pub fn parse(slug: &str) -> Option<Self> {
        match slug {
            "broken-initrd" => Some(Self::BrokenInitrd),
            "failed-zfs-rollback" => Some(Self::FailedZfsRollback),
            "locked-encrypted-pool" => Some(Self::LockedEncryptedPool),
            "corrupted-efi-bls" => Some(Self::CorruptedEfiBls),
            _ => None,
        }
    }

    /// Stable CLI slug.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::BrokenInitrd => "broken-initrd",
            Self::FailedZfsRollback => "failed-zfs-rollback",
            Self::LockedEncryptedPool => "locked-encrypted-pool",
            Self::CorruptedEfiBls => "corrupted-efi-bls",
        }
    }
}

/// One step in a forensic-first disaster-recovery plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryStep {
    /// Human-readable phase label.
    pub phase: &'static str,
    /// Binary basename to execute.
    pub binary: &'static str,
    /// Allowlisted arguments.
    pub args: Vec<String>,
    /// True iff this step mutates pool, filesystem, or EFI state.
    pub mutating: bool,
    /// Operator summary.
    pub summary: &'static str,
}

/// Complete forensic-first plan for one disaster scenario.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryPlan {
    /// Scenario identifier.
    pub scenario: DisasterScenario,
    /// Ordered steps (always starting with strictly read-only forensic steps).
    pub steps: Vec<RecoveryStep>,
}

impl RecoveryPlan {
    /// Returns `true` iff every step before the first mutating step is read-only
    /// and at least one forensic read-only step precedes any repair step.
    #[must_use]
    pub fn is_forensic_first(&self) -> bool {
        let Some(first) = self.steps.first() else {
            return false;
        };
        if first.mutating {
            return false;
        }
        let mut saw_mutating = false;
        for step in &self.steps {
            if step.mutating {
                saw_mutating = true;
            } else if saw_mutating {
                return false;
            }
        }
        true
    }
}

/// Builds a forensic-first recovery plan for `scenario`.
///
/// Under [`OperationMode::ReadOnlyForensic`], only forensic read-only steps are
/// emitted; under [`OperationMode::Repair`], guided repair steps are appended
/// strictly after all forensic checks pass policy authorization.
#[must_use]
pub fn build_recovery_plan(
    scenario: DisasterScenario,
    pool: &str,
    altroot: &str,
    mode: OperationMode<'_>,
) -> RecoveryPlan {
    let mut steps = Vec::new();
    let include_repairs = !matches!(mode, OperationMode::ReadOnlyForensic);

    let push_if_allowed = |steps: &mut Vec<RecoveryStep>,
                           phase: &'static str,
                           summary: &'static str,
                           action: RepairAction<'_>| {
        if let Ok(cmd) = authorize_action(mode, action) {
            steps.push(RecoveryStep {
                phase,
                binary: cmd.binary.as_str(),
                args: cmd.args,
                mutating: is_mutating(&action),
                summary,
            });
        }
    };

    // Forensic phase always runs first.
    push_if_allowed(
        &mut steps,
        "forensic",
        "Enumerate importable ZFS pools without modifying labels",
        RepairAction::ListPools,
    );
    push_if_allowed(
        &mut steps,
        "forensic",
        "Import target pool strictly read-only under altroot",
        RepairAction::ImportReadOnly { pool, altroot },
    );
    push_if_allowed(
        &mut steps,
        "forensic",
        "Inspect uberblocks and dataset tree with zdb",
        RepairAction::InspectZdb { pool },
    );
    push_if_allowed(
        &mut steps,
        "forensic",
        "Inspect UEFI boot manager entries",
        RepairAction::InspectEfiBootEntries,
    );

    if matches!(scenario, DisasterScenario::CorruptedEfiBls) {
        push_if_allowed(
            &mut steps,
            "forensic",
            "Check Secure Boot enrollment status",
            RepairAction::InspectSecureBootStatus,
        );
    }

    if include_repairs {
        match scenario {
            DisasterScenario::BrokenInitrd => {
                push_if_allowed(
                    &mut steps,
                    "repair",
                    "Import pool read-write under altroot for initrd/BLS repair",
                    RepairAction::ImportForRepair { pool, altroot },
                );
                push_if_allowed(
                    &mut steps,
                    "repair",
                    "Mount ESP to restore healthy generation pointer",
                    RepairAction::MountEspRepair {
                        device: "/dev/disk/by-label/EFI",
                        mountpoint: "/mnt/boot",
                    },
                );
            }
            DisasterScenario::FailedZfsRollback => {
                push_if_allowed(
                    &mut steps,
                    "repair",
                    "Import pool read-write under altroot for snapshot rollback",
                    RepairAction::ImportForRepair { pool, altroot },
                );
                push_if_allowed(
                    &mut steps,
                    "repair",
                    "Roll back root dataset to verified pre-rebuild snapshot",
                    RepairAction::RollbackDataset {
                        dataset: "rpool/nixos/root",
                        snapshot: "pre-rebuild-good",
                    },
                );
            }
            DisasterScenario::LockedEncryptedPool => {
                push_if_allowed(
                    &mut steps,
                    "repair",
                    "Import locked pool read-write under altroot without mounting",
                    RepairAction::ImportForRepair { pool, altroot },
                );
                push_if_allowed(
                    &mut steps,
                    "repair",
                    "Unlock encrypted pool with operator-supplied key file",
                    RepairAction::UnlockEncryptedPool {
                        pool,
                        key_file: "/run/recovery/rpool.key",
                    },
                );
            }
            DisasterScenario::CorruptedEfiBls => {
                push_if_allowed(
                    &mut steps,
                    "repair",
                    "Mount ESP read-write to rebuild BLS loader entries",
                    RepairAction::MountEspRepair {
                        device: "/dev/disk/by-label/EFI",
                        mountpoint: "/mnt/boot",
                    },
                );
                push_if_allowed(
                    &mut steps,
                    "repair",
                    "Recreate signed PhiLia093 UEFI boot entry",
                    RepairAction::RestoreEfiBootEntry {
                        disk: "/dev/disk/by-id/target-nvme",
                        loader_efi: "\\EFI\\BOOT\\BOOTX64.EFI",
                    },
                );
            }
        }
    }

    RecoveryPlan { scenario, steps }
}
