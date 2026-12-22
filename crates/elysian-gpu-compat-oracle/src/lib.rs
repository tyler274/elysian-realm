// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-safe multi-vendor GPU driver selector, `/dev/nvidia*` ABI probe suite,
//! and Vulkan/`wgpu` cooperative-matrix fallback ladder oracle.

#![cfg_attr(not(any(test, kani)), no_std)]
#![forbid(unsafe_code)]

pub mod coop_matrix;
#[cfg(kani)]
mod kani_proofs;
pub mod nvidia_abi;
pub mod selector;

pub use coop_matrix::{
    CoopDtype, CoopMatrixCaps, CoopMatrixTier, TileShape, select_coop_matrix_tier,
};
pub use nvidia_abi::{
    MAX_NVIDIA_CTL_MINOR, MAX_NVIDIA_GPU_MINORS, MAX_NVIDIA_UVM_MINORS, NvidiaAbiNode,
    NvidiaAbiProbe, NvidiaProbeError, NvidiaProbeKind, validate_nvidia_ioctl_size,
    validate_nvidia_node, validate_nvidia_proc_version,
};
pub use selector::{
    GpuArch, GpuDeviceDescriptor, GpuDriverChoice, GpuVendor, RejectionReason, SelectionResult,
    VENDOR_AMD, VENDOR_INTEL, VENDOR_NVIDIA, VENDOR_QUALCOMM_A, VENDOR_QUALCOMM_B,
    select_gpu_driver, vendor_from_pci_id,
};
