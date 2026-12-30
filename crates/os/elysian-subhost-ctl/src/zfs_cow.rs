//! Deterministic, shell-free ZFS CoW clone/snapshot/rollback/destroy plan
//! builders confined strictly to `agents/` datasets (`DAB-1475`, `M28.1`).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::policy::{SubhostError, validate_child_dataset, validate_vm_abs_path};

/// Kind of ZFS lifecycle command planned for an L1 sub-host VM dataset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZfsOpKind {
    /// Create a writable CoW clone from a golden base snapshot.
    Clone,
    /// Snapshot an active L1 sub-host clone dataset.
    Snapshot,
    /// Roll back an active L1 sub-host clone dataset to a snapshot.
    Rollback,
    /// Destroy a disposable L1 sub-host clone dataset (never base).
    DestroyClone,
}

/// Shell-free argv representation of a single `zfs` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZfsCommand {
    /// Operation category.
    pub kind: ZfsOpKind,
    /// Executable name (`"zfs"`).
    pub program: &'static str,
    /// Explicit argv slice (never passed through a shell).
    pub args: Vec<String>,
}

/// Validated dataset coordinates for ZFS CoW clone operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZfsClonePlan<'a> {
    /// Parent dataset under `agents/`.
    pub dataset_root: &'a str,
    /// Protected golden base dataset under `dataset_root`.
    pub base_dataset: &'a str,
    /// Active writable clone dataset under `dataset_root` (distinct from base).
    pub active_dataset: &'a str,
    /// Mountpoint for `active_dataset` strictly under `/agents/`.
    pub mountpoint: &'a str,
}

impl<'a> ZfsClonePlan<'a> {
    /// Validates all dataset and mountpoint invariants fail-closed.
    pub fn validate(&self) -> Result<(), SubhostError> {
        validate_child_dataset(self.dataset_root, self.base_dataset)?;
        validate_child_dataset(self.dataset_root, self.active_dataset)?;
        if self.active_dataset == self.base_dataset {
            return Err(SubhostError::ProtectedBaseDataset);
        }
        validate_vm_abs_path(self.mountpoint)?;
        Ok(())
    }
}

/// Validates a ZFS snapshot name (`[A-Za-z0-9._-]+`, non-empty).
pub fn validate_snapshot_name(snap: &str) -> Result<(), SubhostError> {
    if snap.is_empty()
        || !snap
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(SubhostError::InvalidSnapshotName);
    }
    Ok(())
}

/// Plans `zfs clone -o mountpoint=<mountpoint> <base>@<snapshot> <active>`.
pub fn plan_create_clone(
    plan: &ZfsClonePlan<'_>,
    base_snapshot: &str,
) -> Result<ZfsCommand, SubhostError> {
    plan.validate()?;
    validate_snapshot_name(base_snapshot)?;
    Ok(ZfsCommand {
        kind: ZfsOpKind::Clone,
        program: "zfs",
        args: vec![
            "clone".to_string(),
            "-o".to_string(),
            format!("mountpoint={}", plan.mountpoint),
            format!("{}@{base_snapshot}", plan.base_dataset),
            plan.active_dataset.to_string(),
        ],
    })
}

/// Plans `zfs snapshot <active>@<snapshot>`.
pub fn plan_snapshot(plan: &ZfsClonePlan<'_>, snapshot: &str) -> Result<ZfsCommand, SubhostError> {
    plan.validate()?;
    validate_snapshot_name(snapshot)?;
    Ok(ZfsCommand {
        kind: ZfsOpKind::Snapshot,
        program: "zfs",
        args: vec![
            "snapshot".to_string(),
            format!("{}@{snapshot}", plan.active_dataset),
        ],
    })
}

/// Plans `zfs rollback -r <active>@<snapshot>` (refuses to roll back `base_dataset`).
pub fn plan_rollback(plan: &ZfsClonePlan<'_>, snapshot: &str) -> Result<ZfsCommand, SubhostError> {
    plan.validate()?;
    validate_snapshot_name(snapshot)?;
    Ok(ZfsCommand {
        kind: ZfsOpKind::Rollback,
        program: "zfs",
        args: vec![
            "rollback".to_string(),
            "-r".to_string(),
            format!("{}@{snapshot}", plan.active_dataset),
        ],
    })
}

/// Plans `zfs destroy <active>` without `-r` or `-f` (never destroys `base_dataset`).
pub fn plan_destroy_clone(plan: &ZfsClonePlan<'_>) -> Result<ZfsCommand, SubhostError> {
    plan.validate()?;
    Ok(ZfsCommand {
        kind: ZfsOpKind::DestroyClone,
        program: "zfs",
        args: vec!["destroy".to_string(), plan.active_dataset.to_string()],
    })
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::policy::{
        DEFAULT_ACTIVE_DATASET, DEFAULT_BASE_DATASET, DEFAULT_DATASET_ROOT, DEFAULT_VM_DIR,
    };

    fn sample_plan<'a>() -> ZfsClonePlan<'a> {
        ZfsClonePlan {
            dataset_root: DEFAULT_DATASET_ROOT,
            base_dataset: DEFAULT_BASE_DATASET,
            active_dataset: DEFAULT_ACTIVE_DATASET,
            mountpoint: DEFAULT_VM_DIR,
        }
    }

    #[test]
    fn plans_cow_lifecycle_without_shell_or_recursive_destroy() {
        let plan = sample_plan();
        let clone = plan_create_clone(&plan, "golden").unwrap();
        assert_eq!(clone.program, "zfs");
        assert_eq!(clone.args[0], "clone");
        assert_eq!(clone.args[2], "mountpoint=/agents/elysian/vms/subhost-l1");
        assert_eq!(clone.args[3], "agents/elysian/vms/base@golden");
        assert_eq!(clone.args[4], "agents/elysian/vms/subhost-l1");

        let snap = plan_snapshot(&plan, "pre-test-1").unwrap();
        assert_eq!(
            snap.args,
            ["snapshot", "agents/elysian/vms/subhost-l1@pre-test-1"]
        );

        let rb = plan_rollback(&plan, "pre-test-1").unwrap();
        assert_eq!(
            rb.args,
            ["rollback", "-r", "agents/elysian/vms/subhost-l1@pre-test-1"]
        );

        let destroy = plan_destroy_clone(&plan).unwrap();
        assert_eq!(destroy.args, ["destroy", "agents/elysian/vms/subhost-l1"]);
        assert!(!destroy.args.iter().any(|a| a == "-r" || a == "-f"));
    }

    #[test]
    fn refuses_base_dataset_rpool_and_bad_snapshot_names() {
        let mut bad = sample_plan();
        bad.active_dataset = DEFAULT_BASE_DATASET;
        assert_eq!(
            plan_destroy_clone(&bad),
            Err(SubhostError::ProtectedBaseDataset)
        );

        bad = sample_plan();
        bad.active_dataset = "rpool/subhost";
        assert_eq!(
            plan_create_clone(&bad, "golden"),
            Err(SubhostError::DatasetOutsideAgentsPool)
        );

        let plan = sample_plan();
        assert_eq!(
            plan_snapshot(&plan, "bad;rm"),
            Err(SubhostError::InvalidSnapshotName)
        );
        assert_eq!(
            plan_snapshot(&plan, ""),
            Err(SubhostError::InvalidSnapshotName)
        );
    }
}
