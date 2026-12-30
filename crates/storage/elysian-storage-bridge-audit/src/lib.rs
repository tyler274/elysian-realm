//! Pure-safe (`#![forbid(unsafe_code)]`) independent Purple-Team security
//! auditor for Milestone M30 (`DAB-1491`, `DAB-1213`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod flake_leak;
pub mod l1_provision_audit;
pub mod nfs_audit;
pub mod rdma_audit;
pub mod zfs_audit;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;

pub use flake_leak::{LeakFinding, LeakRule, scan_nix_content};
pub use l1_provision_audit::{
    HOST_DENY_PID_A, HOST_DENY_PID_B, HOST_DENY_VID, L1_TARGET_PID, L1_TARGET_VID,
    L1ProvisionTarget, MIN_NVME_ASHIFT, is_l1_format_permitted, validate_l1_provision_target,
};
pub use nfs_audit::{
    NFS_NOBODY_UID, NfsStateId, effective_uid, is_stateid_valid, validate_export_path,
};
pub use rdma_audit::{
    AtomicAuditLedger, AuditSnapshot, RDMA_PERM_READ, RDMA_PERM_REMOTE_READ,
    RDMA_PERM_REMOTE_WRITE, RDMA_PERM_WRITE, RdmaMr, RdmaRequest, is_rdma_access_valid,
    validate_rdma_access,
};
pub use zfs_audit::{ZfsAccessRequest, is_zfs_access_allowed, validate_zfs_access};

/// Unified fail-closed error returned by `elysian-storage-bridge-audit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditError {
    /// Path or dataset name is empty or contains disallowed control bytes.
    InvalidPath,
    /// Path attempted directory traversal, symlink escape, or encoding trick.
    TraversalOrEscape,
    /// Access targets a protected host root or ZFS encryption key path.
    ProtectedTargetDenied,
    /// Dataset is outside the scoped `agents/elysian/{cache,src,ci,forge,vms}` allowlist.
    OutsideAllowedScope,
    /// Write requested against a read-only CAS or snapshot dataset.
    ReadOnlyDataset,
    /// L1 provisioning target rejected by VID:PID denylist, sentinel, or ashift check.
    WrongProvisionTarget,
    /// NFSv4.2 stateid rejected due to boot-epoch mismatch, replay, or token forgery.
    InvalidNfsStateId,
    /// RDMA access rejected (inactive/UAF, PD mismatch, rkey mismatch, perm escalation, or OOB).
    RdmaAccessDenied,
}
