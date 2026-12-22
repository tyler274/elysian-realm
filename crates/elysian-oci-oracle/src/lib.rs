//! Pure-safe `#![no_std]` OCI/K8s pod-spec validator, MicroVM isolation
//! checker, GPU/DMA-BUF cross-tenant fence guard, breakout probe suite, and
//! lock-free ZFS dataset teardown auditor (`DAB-605`).

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod isolation;
pub mod spec_validator;
pub mod zfs_teardown;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use isolation::{
    BreakoutKind, BreakoutProbe, DmaBufFence, DmaBufTenantError, MicroVmPolicy, ProbeOutcome,
    evaluate_breakout_probe, validate_dmabuf_transfer, validate_microvm_policy,
};
pub use spec_validator::{
    CapBit, HostMount, PodSpecPolicy, SpecViolation, validate_mount_path, validate_pod_spec,
};
pub use zfs_teardown::{DatasetState, ZfsTeardownGuard};
