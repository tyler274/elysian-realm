// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! NixOS multi-vendor GPU driver selector policy engine (NVIDIA, AMD, Intel,
//! Qualcomm) enforcing PCI ID, CPU architecture, Secure Boot signing, and
//! IOMMU quarantine invariants.

/// Standard PCI vendor IDs.
pub const VENDOR_NVIDIA: u16 = 0x10DE;
pub const VENDOR_AMD: u16 = 0x1002;
pub const VENDOR_INTEL: u16 = 0x8086;
pub const VENDOR_QUALCOMM_A: u16 = 0x17CB;
pub const VENDOR_QUALCOMM_B: u16 = 0x5143;

/// PCI GPU vendor classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpuVendor {
    Nvidia,
    Amd,
    Intel,
    Qualcomm,
    Unknown(u16),
}

/// Maps a PCI vendor ID to its [`GpuVendor`] classification.
#[must_use]
pub const fn vendor_from_pci_id(vendor_id: u16) -> GpuVendor {
    match vendor_id {
        VENDOR_NVIDIA => GpuVendor::Nvidia,
        VENDOR_AMD => GpuVendor::Amd,
        VENDOR_INTEL => GpuVendor::Intel,
        VENDOR_QUALCOMM_A | VENDOR_QUALCOMM_B => GpuVendor::Qualcomm,
        other => GpuVendor::Unknown(other),
    }
}

/// Target CPU architecture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpuArch {
    X86_64,
    Aarch64,
    Riscv64,
}

/// Hardware and security context describing a detected GPU device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpuDeviceDescriptor {
    pub vendor_id: u16,
    pub device_id: u16,
    pub arch: GpuArch,
    pub secure_boot_enforcing: bool,
    pub module_signature_valid: bool,
    pub iommu_group_isolated: bool,
    pub requires_gsp_rm: bool,
    pub gsp_firmware_present: bool,
    pub open_kernel_supported: bool,
}

/// Driver selected by [`select_gpu_driver`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpuDriverChoice {
    NvidiaOpenGsp,
    AmdDrm,
    IntelXe,
    QualcommFreedreno,
    GenericSoftware,
}

/// Reason a hardware driver was rejected and fell back to `GenericSoftware`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejectionReason {
    UnknownVendor,
    UnsupportedArchitecture,
    UnsignedModuleUnderSecureBoot,
    IommuNotIsolated,
    MissingGspFirmware,
    UnsupportedOpenKernel,
}

/// Deterministic driver-selection outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelectionResult {
    pub vendor: GpuVendor,
    pub driver: GpuDriverChoice,
    pub hardware_accelerated: bool,
    pub rejection: Option<RejectionReason>,
}

const fn fallback(vendor: GpuVendor, reason: RejectionReason) -> SelectionResult {
    SelectionResult {
        vendor,
        driver: GpuDriverChoice::GenericSoftware,
        hardware_accelerated: false,
        rejection: Some(reason),
    }
}

/// Selects a GPU driver fail-closed under Secure Boot signing, IOMMU
/// quarantine, architecture, and NVIDIA GSP-RM firmware policies.
#[must_use]
pub const fn select_gpu_driver(desc: GpuDeviceDescriptor) -> SelectionResult {
    let vendor = vendor_from_pci_id(desc.vendor_id);

    if matches!(vendor, GpuVendor::Unknown(_)) {
        return fallback(vendor, RejectionReason::UnknownVendor);
    }
    if desc.secure_boot_enforcing && !desc.module_signature_valid {
        return fallback(vendor, RejectionReason::UnsignedModuleUnderSecureBoot);
    }
    if !desc.iommu_group_isolated {
        return fallback(vendor, RejectionReason::IommuNotIsolated);
    }

    match (vendor, desc.arch) {
        (GpuVendor::Nvidia, GpuArch::X86_64 | GpuArch::Aarch64) => {
            if !desc.open_kernel_supported {
                return fallback(vendor, RejectionReason::UnsupportedOpenKernel);
            }
            if desc.requires_gsp_rm && !desc.gsp_firmware_present {
                return fallback(vendor, RejectionReason::MissingGspFirmware);
            }
            SelectionResult {
                vendor,
                driver: GpuDriverChoice::NvidiaOpenGsp,
                hardware_accelerated: true,
                rejection: None,
            }
        }
        (GpuVendor::Amd, GpuArch::X86_64 | GpuArch::Aarch64 | GpuArch::Riscv64) => {
            SelectionResult {
                vendor,
                driver: GpuDriverChoice::AmdDrm,
                hardware_accelerated: true,
                rejection: None,
            }
        }
        (GpuVendor::Intel, GpuArch::X86_64) => SelectionResult {
            vendor,
            driver: GpuDriverChoice::IntelXe,
            hardware_accelerated: true,
            rejection: None,
        },
        (GpuVendor::Qualcomm, GpuArch::Aarch64) => SelectionResult {
            vendor,
            driver: GpuDriverChoice::QualcommFreedreno,
            hardware_accelerated: true,
            rejection: None,
        },
        _ => fallback(vendor, RejectionReason::UnsupportedArchitecture),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_nvidia() -> GpuDeviceDescriptor {
        GpuDeviceDescriptor {
            vendor_id: VENDOR_NVIDIA,
            device_id: 0x2B85,
            arch: GpuArch::X86_64,
            secure_boot_enforcing: true,
            module_signature_valid: true,
            iommu_group_isolated: true,
            requires_gsp_rm: true,
            gsp_firmware_present: true,
            open_kernel_supported: true,
        }
    }

    #[test]
    fn selects_all_four_vendors_when_policy_holds() {
        assert_eq!(
            select_gpu_driver(base_nvidia()).driver,
            GpuDriverChoice::NvidiaOpenGsp
        );
        assert_eq!(
            select_gpu_driver(GpuDeviceDescriptor {
                vendor_id: VENDOR_AMD,
                arch: GpuArch::Riscv64,
                ..base_nvidia()
            })
            .driver,
            GpuDriverChoice::AmdDrm
        );
        assert_eq!(
            select_gpu_driver(GpuDeviceDescriptor {
                vendor_id: VENDOR_INTEL,
                arch: GpuArch::X86_64,
                ..base_nvidia()
            })
            .driver,
            GpuDriverChoice::IntelXe
        );
        assert_eq!(
            select_gpu_driver(GpuDeviceDescriptor {
                vendor_id: VENDOR_QUALCOMM_A,
                arch: GpuArch::Aarch64,
                ..base_nvidia()
            })
            .driver,
            GpuDriverChoice::QualcommFreedreno
        );
    }

    #[test]
    fn fails_closed_on_unsigned_iommu_missing_gsp_and_arch_mismatch() {
        let unsigned = select_gpu_driver(GpuDeviceDescriptor {
            module_signature_valid: false,
            ..base_nvidia()
        });
        assert_eq!(unsigned.driver, GpuDriverChoice::GenericSoftware);
        assert_eq!(
            unsigned.rejection,
            Some(RejectionReason::UnsignedModuleUnderSecureBoot)
        );

        let no_iommu = select_gpu_driver(GpuDeviceDescriptor {
            iommu_group_isolated: false,
            ..base_nvidia()
        });
        assert_eq!(no_iommu.driver, GpuDriverChoice::GenericSoftware);
        assert_eq!(no_iommu.rejection, Some(RejectionReason::IommuNotIsolated));

        let no_gsp = select_gpu_driver(GpuDeviceDescriptor {
            gsp_firmware_present: false,
            ..base_nvidia()
        });
        assert_eq!(no_gsp.driver, GpuDriverChoice::GenericSoftware);
        assert_eq!(no_gsp.rejection, Some(RejectionReason::MissingGspFirmware));

        let qcom_x86 = select_gpu_driver(GpuDeviceDescriptor {
            vendor_id: VENDOR_QUALCOMM_B,
            arch: GpuArch::X86_64,
            ..base_nvidia()
        });
        assert_eq!(
            qcom_x86.rejection,
            Some(RejectionReason::UnsupportedArchitecture)
        );
    }
}
