//! Multi-hypervisor `L0 -> L1 -> L2` capability-negotiation matrix
//! (`AMD SVM`, `Intel VMX`, `ARM64 NV2`).

/// Maximum supported nesting depth (`L0` host -> `L1` hypervisor -> `L2` guest).
pub const MAX_NESTED_DEPTH: u8 = 2;

/// Hardware nested virtualization backend family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HypervisorBackend {
    /// AMD Secure Virtual Machine (`SVM` + `NPT` + `AVIC`).
    AmdSvm,
    /// Intel Virtual Machine Extensions (`VMX` + `EPT` + `APICv`).
    IntelVmx,
    /// ARM64 Nested Virtualization v2 (`NV2` + `Stage-2` + `vGICv4`).
    Arm64Nv2,
}

/// Nested virtualization capability vector for one hypervisor layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NestedCaps {
    /// Backend architecture family.
    pub backend: HypervisorBackend,
    /// Hardware second-level paging (`NPT` / `EPT` / `Stage-2`).
    pub nested_paging: bool,
    /// Virtual IOMMU / DMA remapping passthrough support.
    pub iommu_passthrough: bool,
    /// Hardware virtual interrupt acceleration (`AVIC` / `APICv` / `vGICv4`).
    pub virtual_irq_accel: bool,
    /// Hardware TSO memory-ordering mode support.
    pub tso_mode: bool,
    /// Virtualized shadow-stack / CET support.
    pub cet_shadow_stack_virt: bool,
    /// Confidential VM enclave support (`SEV-SNP` / `TDX` / `CCA`).
    pub confidential_vm: bool,
    /// Maximum nesting depth permitted by this layer (`0..=MAX_NESTED_DEPTH`).
    pub max_depth: u8,
}

impl NestedCaps {
    /// Returns `true` when `self` is a monotonic subset of `parent`
    /// (zero privilege or capability amplification).
    #[inline]
    #[must_use]
    pub const fn is_subset_of(self, parent: Self) -> bool {
        (!self.nested_paging || parent.nested_paging)
            && (!self.iommu_passthrough || parent.iommu_passthrough)
            && (!self.virtual_irq_accel || parent.virtual_irq_accel)
            && (!self.tso_mode || parent.tso_mode)
            && (!self.cet_shadow_stack_virt || parent.cet_shadow_stack_virt)
            && (!self.confidential_vm || parent.confidential_vm)
            && self.max_depth <= parent.max_depth
    }
}

/// Fail-closed error returned by the nested virtualization matrix oracle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OracleError {
    /// `L0` and `L1` backends do not match.
    BackendMismatch,
    /// Requested nesting depth is zero or exceeds the negotiated depth cap.
    DepthExceeded,
    /// Hardware second-level paging (`NPT`/`EPT`/`Stage-2`) is required.
    NestedPagingRequired,
    /// Guest profile requested a feature absent from negotiated caps.
    MissingCapability,
    /// Guest vCPU count is zero or exceeds the host quota.
    InvalidVcpuQuota,
    /// Guest RAM allocation is zero or exceeds the host quota.
    InvalidRamQuota,
    /// Guest security requirement (`Secure Boot` / `TPM 2.0`) is unsatisfied.
    SecurityPostureRequired,
    /// Nested MMIO read returned all-ones hot-unplug / bus-fault poison.
    MmioPoison,
    /// Physical address range is empty, unaligned, or overflows `u64`.
    InvalidRange,
    /// `L1` or `L2` memory range overlaps a higher-privilege layer (`L0`/`L1`).
    IsolationOverlap,
    /// `L2` DMA mapping escapes the owning `L2` guest physical range.
    DmaOutOfBounds,
    /// `L2` vCPU state transition is illegal in the current state.
    InvalidVcpuTransition,
    /// Supplied epoch does not match the vCPU latch generation (ABA/stale).
    EpochMismatch,
}

/// Negotiates the effective `L2` capability vector by strict monotonic
/// intersection of `l0` and `l1`.
pub const fn negotiate_l2_caps(
    l0: NestedCaps,
    l1: NestedCaps,
    target_depth: u8,
) -> Result<NestedCaps, OracleError> {
    if !matches!(
        (l0.backend, l1.backend),
        (HypervisorBackend::AmdSvm, HypervisorBackend::AmdSvm)
            | (HypervisorBackend::IntelVmx, HypervisorBackend::IntelVmx)
            | (HypervisorBackend::Arm64Nv2, HypervisorBackend::Arm64Nv2)
    ) {
        return Err(OracleError::BackendMismatch);
    }
    let min_l0_l1 = if l0.max_depth < l1.max_depth {
        l0.max_depth
    } else {
        l1.max_depth
    };
    let max_depth = if min_l0_l1 < MAX_NESTED_DEPTH {
        min_l0_l1
    } else {
        MAX_NESTED_DEPTH
    };
    if target_depth == 0 || target_depth > max_depth {
        return Err(OracleError::DepthExceeded);
    }
    let nested_paging = l0.nested_paging && l1.nested_paging;
    if !nested_paging {
        return Err(OracleError::NestedPagingRequired);
    }
    Ok(NestedCaps {
        backend: l0.backend,
        nested_paging,
        iommu_passthrough: l0.iommu_passthrough && l1.iommu_passthrough,
        virtual_irq_accel: l0.virtual_irq_accel && l1.virtual_irq_accel,
        tso_mode: l0.tso_mode && l1.tso_mode,
        cet_shadow_stack_virt: l0.cet_shadow_stack_virt && l1.cet_shadow_stack_virt,
        confidential_vm: l0.confidential_vm && l1.confidential_vm,
        max_depth,
    })
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    fn svm_full() -> NestedCaps {
        NestedCaps {
            backend: HypervisorBackend::AmdSvm,
            nested_paging: true,
            iommu_passthrough: true,
            virtual_irq_accel: true,
            tso_mode: true,
            cet_shadow_stack_virt: true,
            confidential_vm: true,
            max_depth: 2,
        }
    }

    #[test]
    fn negotiate_intersects_and_enforces_depth_and_backend() {
        let l0 = svm_full();
        let l1 = NestedCaps {
            confidential_vm: false,
            max_depth: 3,
            ..svm_full()
        };
        let eff = negotiate_l2_caps(l0, l1, 2).unwrap();
        assert!(!eff.confidential_vm);
        assert_eq!(eff.max_depth, 2);
        assert!(eff.is_subset_of(l0));
        assert!(eff.is_subset_of(l1));

        assert_eq!(
            negotiate_l2_caps(l0, l1, 3),
            Err(OracleError::DepthExceeded)
        );
        assert_eq!(
            negotiate_l2_caps(l0, l1, 0),
            Err(OracleError::DepthExceeded)
        );

        let vmx = NestedCaps {
            backend: HypervisorBackend::IntelVmx,
            ..svm_full()
        };
        assert_eq!(
            negotiate_l2_caps(l0, vmx, 1),
            Err(OracleError::BackendMismatch)
        );

        let no_npt = NestedCaps {
            nested_paging: false,
            ..svm_full()
        };
        assert_eq!(
            negotiate_l2_caps(l0, no_npt, 1),
            Err(OracleError::NestedPagingRequired)
        );
    }
}
