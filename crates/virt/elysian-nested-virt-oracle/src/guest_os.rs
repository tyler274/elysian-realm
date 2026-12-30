//! Multi-OS guest profile contract validator (`Elysia`, `Linux`,
//! `Windows/VBS`, `FreeBSD`).

use crate::matrix::{HypervisorBackend, NestedCaps, OracleError};

/// Guest OS class validated against the negotiated nested capability vector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestOsKind {
    /// Elysia microkernel / OS guest.
    Elysia,
    /// Linux guest kernel.
    Linux,
    /// Windows guest with Virtualization-Based Security (`VBS` / Hyper-V).
    WindowsVbs,
    /// FreeBSD guest kernel.
    FreeBsd,
}

/// Resource and security contract declared for a nested `L1`/`L2` guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuestProfile {
    /// Guest OS family.
    pub os: GuestOsKind,
    /// Required hypervisor backend.
    pub backend: HypervisorBackend,
    /// Requested vCPU count (`1..=max_vcpus`).
    pub vcpus: u16,
    /// Requested RAM in MiB (`1..=max_ram_mib`).
    pub ram_mib: u64,
    /// Require hardware nested paging (`NPT` / `EPT` / `Stage-2`).
    pub require_nested_paging: bool,
    /// Require confidential VM support (`SEV-SNP` / `TDX` / `CCA`).
    pub require_confidential_vm: bool,
    /// Require virtualized CET shadow-stack support.
    pub require_cet_shadow_stack: bool,
    /// Guest firmware has Secure Boot enforcing active.
    pub secure_boot_enforcing: bool,
    /// Guest has virtual or firmware TPM 2.0 attached.
    pub tpm2_attached: bool,
    /// Requested nesting depth (`1..=MAX_NESTED_DEPTH`).
    pub target_depth: u8,
}

/// Validated launch verdict emitted by [`validate_guest_profile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuestAuditVerdict {
    /// Accepted guest OS class.
    pub os: GuestOsKind,
    /// Confirmed nesting depth.
    pub depth: u8,
    /// `true` when confidential VM protection is active for this guest.
    pub confidential_active: bool,
}

/// Validates `profile` against `caps` and host resource quotas.
pub const fn validate_guest_profile(
    profile: GuestProfile,
    caps: NestedCaps,
    max_vcpus: u16,
    max_ram_mib: u64,
) -> Result<GuestAuditVerdict, OracleError> {
    if !matches!(
        (profile.backend, caps.backend),
        (HypervisorBackend::AmdSvm, HypervisorBackend::AmdSvm)
            | (HypervisorBackend::IntelVmx, HypervisorBackend::IntelVmx)
            | (HypervisorBackend::Arm64Nv2, HypervisorBackend::Arm64Nv2)
    ) {
        return Err(OracleError::BackendMismatch);
    }
    if profile.vcpus == 0 || profile.vcpus > max_vcpus {
        return Err(OracleError::InvalidVcpuQuota);
    }
    if profile.ram_mib == 0 || profile.ram_mib > max_ram_mib {
        return Err(OracleError::InvalidRamQuota);
    }
    if profile.target_depth == 0 || profile.target_depth > caps.max_depth {
        return Err(OracleError::DepthExceeded);
    }
    if profile.require_nested_paging && !caps.nested_paging {
        return Err(OracleError::NestedPagingRequired);
    }
    if profile.require_confidential_vm && !caps.confidential_vm {
        return Err(OracleError::MissingCapability);
    }
    if profile.require_cet_shadow_stack && !caps.cet_shadow_stack_virt {
        return Err(OracleError::MissingCapability);
    }

    match profile.os {
        GuestOsKind::WindowsVbs => {
            if !caps.nested_paging {
                return Err(OracleError::NestedPagingRequired);
            }
            if !profile.secure_boot_enforcing || !profile.tpm2_attached {
                return Err(OracleError::SecurityPostureRequired);
            }
            if !caps.confidential_vm && !caps.cet_shadow_stack_virt {
                return Err(OracleError::MissingCapability);
            }
        }
        GuestOsKind::Elysia => {
            if !caps.nested_paging {
                return Err(OracleError::NestedPagingRequired);
            }
            if !profile.secure_boot_enforcing {
                return Err(OracleError::SecurityPostureRequired);
            }
            if profile.require_confidential_vm && !profile.tpm2_attached {
                return Err(OracleError::SecurityPostureRequired);
            }
        }
        GuestOsKind::Linux | GuestOsKind::FreeBsd => {}
    }

    Ok(GuestAuditVerdict {
        os: profile.os,
        depth: profile.target_depth,
        confidential_active: profile.require_confidential_vm && caps.confidential_vm,
    })
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    fn caps() -> NestedCaps {
        NestedCaps {
            backend: HypervisorBackend::AmdSvm,
            nested_paging: true,
            iommu_passthrough: false,
            virtual_irq_accel: true,
            tso_mode: true,
            cet_shadow_stack_virt: true,
            confidential_vm: true,
            max_depth: 2,
        }
    }

    #[test]
    fn guest_profiles_fail_closed_on_vbs_and_quota_gaps() {
        let vbs = GuestProfile {
            os: GuestOsKind::WindowsVbs,
            backend: HypervisorBackend::AmdSvm,
            vcpus: 4,
            ram_mib: 4096,
            require_nested_paging: true,
            require_confidential_vm: true,
            require_cet_shadow_stack: true,
            secure_boot_enforcing: true,
            tpm2_attached: true,
            target_depth: 2,
        };
        let v = validate_guest_profile(vbs, caps(), 16, 16384).unwrap();
        assert!(v.confidential_active);
        assert_eq!(v.depth, 2);

        let no_tpm = GuestProfile {
            tpm2_attached: false,
            ..vbs
        };
        assert_eq!(
            validate_guest_profile(no_tpm, caps(), 16, 16384),
            Err(OracleError::SecurityPostureRequired)
        );
        assert_eq!(
            validate_guest_profile(vbs, caps(), 2, 16384),
            Err(OracleError::InvalidVcpuQuota)
        );
        assert_eq!(
            validate_guest_profile(vbs, caps(), 16, 1024),
            Err(OracleError::InvalidRamQuota)
        );
    }
}
