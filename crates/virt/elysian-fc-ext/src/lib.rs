//! Pure-safe `#![no_std]` (`+ alloc`) Firecracker fast-loop extensions
//! (`M46.4`, `DAB-1946`).
//!
//! Composes directly with [`elysian_vmm_faultblk`], [`elysian_vmm_seedfat`],
//! and [`elysian_vmm_usernet`] without any GPL/LGPL/C dependencies.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod config;
pub mod cpuid;
pub mod devices;
pub mod gdbstub;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use config::{
    AtomicFcExtLifecycle, FcExtConfig, FcExtError, FcExtLifecycleState, MAX_MEM_MIB, MAX_VCPUS,
    MIN_MEM_MIB, render_extension_manifest_json, render_firecracker_json, validate_fc_ext_config,
};
pub use cpuid::{
    AMD_EXT_LEAF_FEATURES, AMD_EXT_LEAF_SVM, AMD_SVM_ECX_BIT, AMD_SVM_EDX_SAFE_MASK, CpuVendor,
    CpuidMask, INTEL_LEAF_FEATURES, INTEL_VMX_ECX_BIT, MSR_AMD_VM_CR, MSR_AMD_VM_HSAVE_PA,
    MSR_INTEL_FEATURE_CONTROL, MSR_INTEL_VMX_BASIC, NestedVirtPolicy, allowed_nested_msrs,
    compute_cpuid_masks,
};
pub use devices::{FaultBlkAttachment, SeedFatAttachment, UsernetAttachment};
pub use gdbstub::{
    ALLOWED_UNIX_PREFIXES, GDB_PORT_MAX, GDB_PORT_MIN, GDB_UNIX_SOCKET_MODE, GdbEndpoint,
    MAX_GDB_SOCKET_PATH, validate_gdb_endpoint,
};
