//! Clean-room pure-safe `#![no_std]` control plane for NVIDIA vGSP GPU
//! sharing: VRAM slice / `mdev` lifecycle planner, default-deny RPC and GMMU
//! PTE policy verifier, lock-free absorbing latch, and Mock-GSP multi-VM
//! conformance harness (`DAB-1833`).

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod conformance;
pub mod latch;
pub mod policy;
pub mod profile;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use conformance::{ConformanceReport, ScenarioResult, run_mock_gsp_conformance};
pub use latch::{
    AtomicVgspCtlLatch, CTL_ACTIVE_MASK, CTL_FAULT_BIT, CTL_FLR_DONE_BIT, CTL_MAX_ACTIVE,
    CTL_RESTORE_ARMED_BIT,
};
pub use policy::{
    AttachRequest, GMMU_PTE_EXEC_DISABLE, GMMU_PTE_PRESENT, GMMU_PTE_USER, GMMU_PTE_VALID_MASK,
    GMMU_PTE_WRITABLE, PCI_CLASS_DISPLAY, PCI_CLASS_STORAGE, PolicyError, RTX_4090_AUDIO_DEVICE_ID,
    RTX_4090_DEVICE_ID, RTX_4090_VENDOR_ID, RpcCommand, SAMSUNG_980_PRO_DEVICE_ID,
    SAMSUNG_990_PRO_DEVICE_ID, SAMSUNG_VENDOR_ID, is_denied_host_storage, is_protected_boot_mount,
    is_protected_pool, validate_gmmu_pte_flags, validate_mediated_gpu_attach,
    validate_paired_rtx_audio, validate_rpc_command,
};
pub use profile::{
    MdevPlanEntry, MdevState, MdevUuid, ProfileError, SlicePlanner, VGSP_MAX_INSTANCES,
    VGSP_PROFILE_4G_MIB, VGSP_PROFILE_8G_MIB, VGSP_PROFILE_12G_MIB, VGSP_RTX4090_TOTAL_MIB,
    VgspProfile,
};
