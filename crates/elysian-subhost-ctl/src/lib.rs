//! Pure-safe `#![no_std]` (`+ alloc`) controller for the opt-in L1 Elysian
//! sub-host lab VM (`DAB-1475`, `M28.1`).
//!
//! Composes directly with `elysian_nested_virt_oracle` for nested
//! virtualization capability negotiation, guest security posture enforcement,
//! and the lock-free `L2` vCPU state latch.
//!
//! - [`policy`]: Fail-closed storage, socket, `kvm_amd.nested`, and nested
//!   capability validation.
//! - [`zfs_cow`]: Shell-free `zfs` CoW clone/snapshot/rollback/destroy plans
//!   confined to `agents/` datasets.
//! - [`qmp`]: QMP Unix socket path validation, command encoding, and status
//!   response parsing.
//! - [`state`]: Single-word epoch-tagged [`AtomicSubhostState`] latch and
//!   [`SubhostController`] combining `L1` lifecycle with `L2` vCPU state.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod policy;
pub mod qmp;
pub mod state;
pub mod zfs_cow;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use elysian_nested_virt_oracle::{
    AtomicL2VcpuLatch, GuestAuditVerdict, GuestOsKind, GuestProfile, HypervisorBackend,
    L2VcpuState, NestedCaps, OracleError, negotiate_l2_caps, validate_guest_profile,
};
pub use policy::{
    DEFAULT_ACTIVE_DATASET, DEFAULT_BASE_DATASET, DEFAULT_BASE_SNAPSHOT, DEFAULT_DATASET_ROOT,
    DEFAULT_RUNTIME_DIR, DEFAULT_TMP_DIR, DEFAULT_VM_DIR, MIN_MEMORY_MIB, MIN_VCPUS, MIN_VSOCK_CID,
    SubhostConfig, SubhostError, ValidatedSubhostPlan, parse_nested_virt_param, validate_config,
    validate_dataset_path, validate_vm_abs_path,
};
pub use qmp::{
    QmpCommand, QmpRunState, QmpStatus, encode_qmp_command, parse_qmp_status,
    validate_qmp_socket_path,
};
pub use state::{AtomicSubhostState, SubhostController, SubhostState};
pub use zfs_cow::{
    ZfsClonePlan, ZfsCommand, ZfsOpKind, plan_create_clone, plan_destroy_clone, plan_rollback,
    plan_snapshot, validate_snapshot_name,
};
