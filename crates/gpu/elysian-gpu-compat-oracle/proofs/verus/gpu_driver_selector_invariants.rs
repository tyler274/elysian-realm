// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Unbounded Verus SMT proofs for elysian-gpu-compat-oracle:
//   - Multi-vendor GPU selector Secure Boot, IOMMU, arch, and GSP-RM invariants
//   - NVIDIA device-node minor, ioctl size, and GSP-RM version floor bounds
//   - Vulkan/wgpu cooperative-matrix fallback ladder monotonicity and alignment
//   - Non-vacuous inhabitation witnesses and necessity counterexamples
//
// Zero assume / admit / external_body / unsafe.

use vstd::prelude::*;

verus! {

pub mod driver_selector_model {
    use vstd::prelude::*;

    pub enum Vendor {
        Nvidia,
        Amd,
        Intel,
        Qualcomm,
        Unknown,
    }

    pub enum Arch {
        X86_64,
        Aarch64,
        Riscv64,
    }

    pub enum DriverChoice {
        NvidiaOpenGsp,
        AmdDrm,
        IntelXe,
        QualcommFreedreno,
        GenericSoftware,
    }

    pub struct DevicePolicy {
        pub vendor: Vendor,
        pub arch: Arch,
        pub secure_boot_enforcing: bool,
        pub module_signature_valid: bool,
        pub iommu_group_isolated: bool,
        pub requires_gsp_rm: bool,
        pub gsp_firmware_present: bool,
        pub open_kernel_supported: bool,
    }

    pub open spec fn select_driver(d: DevicePolicy) -> DriverChoice {
        match d.vendor {
            Vendor::Unknown => DriverChoice::GenericSoftware,
            _ => {
                if d.secure_boot_enforcing && !d.module_signature_valid {
                    DriverChoice::GenericSoftware
                } else if !d.iommu_group_isolated {
                    DriverChoice::GenericSoftware
                } else {
                    match (d.vendor, d.arch) {
                        (Vendor::Nvidia, Arch::X86_64) | (Vendor::Nvidia, Arch::Aarch64) => {
                            if !d.open_kernel_supported {
                                DriverChoice::GenericSoftware
                            } else if d.requires_gsp_rm && !d.gsp_firmware_present {
                                DriverChoice::GenericSoftware
                            } else {
                                DriverChoice::NvidiaOpenGsp
                            }
                        }
                        (Vendor::Amd, _) => DriverChoice::AmdDrm,
                        (Vendor::Intel, Arch::X86_64) => DriverChoice::IntelXe,
                        (Vendor::Qualcomm, Arch::Aarch64) => DriverChoice::QualcommFreedreno,
                        _ => DriverChoice::GenericSoftware,
                    }
                }
            }
        }
    }

    /// Any hardware-accelerated selection satisfies Secure Boot, IOMMU, and GSP-RM invariants.
    pub proof fn lemma_hw_driver_is_fail_closed_safe(d: DevicePolicy)
        requires
            select_driver(d) != DriverChoice::GenericSoftware,
        ensures
            d.vendor != Vendor::Unknown,
            d.iommu_group_isolated,
            !d.secure_boot_enforcing || d.module_signature_valid,
            select_driver(d) == DriverChoice::NvidiaOpenGsp
                ==> (d.open_kernel_supported && (!d.requires_gsp_rm || d.gsp_firmware_present)),
    {
    }

    /// Non-vacuous witness and counterexamples demonstrating fail-closed necessity.
    pub proof fn lemma_selector_witness_and_counterexamples()
        ensures
            ({
                let good = DevicePolicy {
                    vendor: Vendor::Nvidia,
                    arch: Arch::X86_64,
                    secure_boot_enforcing: true,
                    module_signature_valid: true,
                    iommu_group_isolated: true,
                    requires_gsp_rm: true,
                    gsp_firmware_present: true,
                    open_kernel_supported: true,
                };
                let unsigned = DevicePolicy { module_signature_valid: false, ..good };
                let no_iommu = DevicePolicy { iommu_group_isolated: false, ..good };
                let no_gsp = DevicePolicy { gsp_firmware_present: false, ..good };
                select_driver(good) == DriverChoice::NvidiaOpenGsp
                    && select_driver(unsigned) == DriverChoice::GenericSoftware
                    && select_driver(no_iommu) == DriverChoice::GenericSoftware
                    && select_driver(no_gsp) == DriverChoice::GenericSoftware
            }),
    {
    }
}

pub mod nvidia_abi_model {
    use vstd::prelude::*;

    pub spec const MAX_GPU_MINORS: nat = 127;
    pub spec const MAX_IOCTL_SIZE: nat = 1048576;
    pub spec const MIN_GSP_MAJOR: nat = 550;

    pub open spec fn valid_gpu_minor(minor: nat) -> bool {
        minor <= MAX_GPU_MINORS
    }

    pub open spec fn valid_ioctl_size(size: nat) -> bool {
        size > 0 && size <= MAX_IOCTL_SIZE
    }

    pub open spec fn valid_gsp_major(major: nat) -> bool {
        major >= MIN_GSP_MAJOR
    }

    /// Valid ABI parameters are strictly bounded and non-zero.
    pub proof fn lemma_nvidia_abi_bounds(minor: nat, size: nat, major: nat)
        requires
            valid_gpu_minor(minor),
            valid_ioctl_size(size),
            valid_gsp_major(major),
        ensures
            minor < 128,
            0 < size && size <= 1048576,
            major >= 550,
    {
    }

    /// Non-vacuous witness and boundary counterexamples for NVIDIA ABI probes.
    pub proof fn lemma_nvidia_abi_witness_and_counterexamples()
        ensures
            valid_gpu_minor(0) && valid_gpu_minor(127) && !valid_gpu_minor(128),
            valid_ioctl_size(64) && !valid_ioctl_size(0) && !valid_ioctl_size(1048577),
            valid_gsp_major(570) && !valid_gsp_major(535),
    {
    }
}

pub mod coop_matrix_model {
    use vstd::prelude::*;

    pub struct Caps {
        pub has_nv: bool,
        pub has_khr: bool,
        pub has_subgroup: bool,
        pub subgroup_size: nat,
        pub m: nat,
        pub n: nat,
        pub k: nat,
    }

    pub open spec fn aligned(c: Caps, align: nat) -> bool {
        align > 0
            && c.m > 0 && c.n > 0 && c.k > 0
            && c.m % align == 0 && c.n % align == 0 && c.k % align == 0
    }

    pub open spec fn tier_rank(c: Caps) -> nat {
        if c.has_nv && aligned(c, 16) {
            3
        } else if c.has_khr && aligned(c, 16) {
            2
        } else if c.has_subgroup && c.subgroup_size >= 16 && aligned(c, 8) {
            1
        } else {
            0
        }
    }

    /// Removing NV capability can never raise the selected tier rank.
    pub proof fn lemma_tier_monotone_in_nv_cap(c: Caps)
        ensures
            tier_rank(Caps { has_nv: false, ..c }) <= tier_rank(c),
    {
    }

    /// Removing KHR capability can never raise the selected tier rank.
    pub proof fn lemma_tier_monotone_in_khr_cap(c: Caps)
        ensures
            tier_rank(Caps { has_khr: false, ..c }) <= tier_rank(c),
    {
    }

    /// Any hardware cooperative-matrix tier requires 16-element tile alignment.
    pub proof fn lemma_hw_coop_matrix_requires_align_16(c: Caps)
        requires
            tier_rank(c) >= 2,
        ensures
            aligned(c, 16),
    {
    }
}

fn main() {}

} // verus!
