//! Pure-safe `#![no_std]` OCI/K8s pod-spec validator, MicroVM isolation
//! checker, GPU/DMA-BUF cross-tenant fence guard, breakout probe suite, and
//! lock-free ZFS dataset teardown auditor (`DAB-605`).

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod escape_audit;
pub mod isolation;
pub mod spec_validator;
pub mod zfs_teardown;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use escape_audit::{
    AtomicAuditLatch, AuditLatchState, ESCAPE_VECTOR_COUNT, EscapeAuditSummary, EscapeVector,
    MAX_NESTED_VIRT_DEPTH, MAX_WORKER_CPU_QUOTA_PCT, MAX_WORKER_MEM_MIB, MAX_WORKER_PIDS,
    MAX_WORKER_ZFS_QUOTA_MIB, VectorVerdict, audit_confinement_gates, audit_gpu_drm_isolation,
    audit_nested_virt_isolation, audit_network_ssrf, audit_nix_daemon_socket, audit_pod_sock_auth,
    audit_resource_quotas, audit_zfs_cache_traversal, evaluate_escape_audit, is_safe_audit_path,
};

pub use isolation::{
    BreakoutKind, BreakoutProbe, DmaBufFence, DmaBufTenantError, MicroVmPolicy, ProbeOutcome,
    evaluate_breakout_probe, validate_dmabuf_transfer, validate_microvm_policy,
};
pub use spec_validator::{
    CapBit, HostMount, PodSpecPolicy, SpecViolation, validate_mount_path, validate_pod_spec,
};
pub use zfs_teardown::{DatasetState, ZfsTeardownGuard};
