// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zero-assumption Kani CBMC proofs for `elysian-gpu-compat-oracle`.

use crate::coop_matrix::{
    CoopDtype, CoopMatrixCaps, CoopMatrixTier, TileShape, select_coop_matrix_tier,
};
use crate::nvidia_abi::{
    MAX_NVIDIA_GPU_MINORS, MAX_NVIDIA_IOCTL_SIZE, MIN_NVIDIA_GSP_MAJOR, NvidiaProbeError,
    validate_nvidia_ioctl_size, validate_nvidia_node, validate_nvidia_proc_version,
};
use crate::selector::{
    GpuArch, GpuDeviceDescriptor, GpuDriverChoice, GpuVendor, select_gpu_driver, vendor_from_pci_id,
};

#[kani::proof]
fn kani_selector_enforces_secure_boot_and_iommu() {
    let arch = match kani::any::<u8>() % 3 {
        0 => GpuArch::X86_64,
        1 => GpuArch::Aarch64,
        _ => GpuArch::Riscv64,
    };
    let desc = GpuDeviceDescriptor {
        vendor_id: kani::any(),
        device_id: kani::any(),
        arch,
        secure_boot_enforcing: kani::any(),
        module_signature_valid: kani::any(),
        iommu_group_isolated: kani::any(),
        requires_gsp_rm: kani::any(),
        gsp_firmware_present: kani::any(),
        open_kernel_supported: kani::any(),
    };
    let res = select_gpu_driver(desc);
    if res.hardware_accelerated {
        assert!(res.driver != GpuDriverChoice::GenericSoftware);
        assert!(res.rejection.is_none());
        assert!(desc.iommu_group_isolated);
        assert!(!desc.secure_boot_enforcing || desc.module_signature_valid);
        assert!(!matches!(
            vendor_from_pci_id(desc.vendor_id),
            GpuVendor::Unknown(_)
        ));
        if res.driver == GpuDriverChoice::NvidiaOpenGsp {
            assert!(desc.open_kernel_supported);
            assert!(!desc.requires_gsp_rm || desc.gsp_firmware_present);
        }
    } else {
        assert_eq!(res.driver, GpuDriverChoice::GenericSoftware);
        assert!(res.rejection.is_some());
    }
}

#[kani::proof]
fn kani_nvidia_ioctl_and_version_bounds() {
    let size: usize = kani::any();
    let res = validate_nvidia_ioctl_size(size);
    if res.is_ok() {
        assert!(size > 0 && size <= MAX_NVIDIA_IOCTL_SIZE);
    } else if size == 0 {
        assert_eq!(res, Err(NvidiaProbeError::IoctlSizeZero));
    } else {
        assert_eq!(res, Err(NvidiaProbeError::IoctlSizeTooLarge));
    }

    let major: u16 = kani::any();
    let minor: u16 = kani::any();
    let vres = validate_nvidia_proc_version(major, minor);
    if vres.is_ok() {
        assert!(major >= MIN_NVIDIA_GSP_MAJOR);
    }
}

#[kani::proof]
fn kani_nvidia_gpu_node_minor_bounded() {
    let d0: u8 = b'0' + (kani::any::<u8>() % 10);
    let d1: u8 = b'0' + (kani::any::<u8>() % 10);
    let d2: u8 = b'0' + (kani::any::<u8>() % 10);
    let mut path = [0u8; 14];
    path[..11].copy_from_slice(b"/dev/nvidia");
    path[11] = d0;
    path[12] = d1;
    path[13] = d2;
    let res = validate_nvidia_node(&path);
    if let Ok(probe) = res {
        assert!(probe.path_ok && probe.minor_ok);
        assert!(probe.node.minor <= MAX_NVIDIA_GPU_MINORS);
    }
}

#[kani::proof]
fn kani_coop_matrix_ladder_monotone() {
    let dtype = match kani::any::<u8>() & 3 {
        0 => CoopDtype::F16,
        1 => CoopDtype::Bf16,
        2 => CoopDtype::F32,
        _ => CoopDtype::I8,
    };
    let tile = TileShape {
        m: kani::any(),
        n: kani::any(),
        k: kani::any(),
    };
    let has_nv: bool = kani::any();
    let has_khr: bool = kani::any();
    let has_sg: bool = kani::any();
    let subgroup_size: u16 = kani::any();

    let caps_full = CoopMatrixCaps {
        has_nv_coop_matrix: has_nv,
        has_khr_coop_matrix: has_khr,
        has_subgroup_ops: has_sg,
        subgroup_size,
        dtype,
        tile,
    };
    let caps_no_nv = CoopMatrixCaps {
        has_nv_coop_matrix: false,
        ..caps_full
    };
    let t_full = select_coop_matrix_tier(caps_full);
    let t_no_nv = select_coop_matrix_tier(caps_no_nv);
    assert!(t_no_nv.rank() <= t_full.rank());
    if t_full == CoopMatrixTier::CooperativeMatrixNv
        || t_full == CoopMatrixTier::CooperativeMatrixKhr
    {
        assert!(tile.is_aligned(16));
    }
}
