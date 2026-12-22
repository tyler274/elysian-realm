//! MicroVM isolation policy, GPU/DMA-BUF P2P cross-tenant fence guard, and
//! container breakout probe evaluation suite.

/// Maximum permitted vCPU count for an isolated tenant MicroVM.
pub const MAX_MICROVM_VCPUS: u16 = 64;

/// Maximum permitted RAM allocation (in MiB) for an isolated tenant MicroVM.
pub const MAX_MICROVM_MEM_MIB: u64 = 65_536;

/// MicroVM isolation configuration descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MicroVmPolicy {
    /// Assigned vCPU count (`1..=MAX_MICROVM_VCPUS`).
    pub vcpus: u16,
    /// Assigned guest RAM in MiB (`16..=MAX_MICROVM_MEM_MIB`).
    pub mem_mib: u64,
    /// Whether the VMM process runs inside a seccomp-restricted sandbox.
    pub seccomp_jailed: bool,
    /// Whether IOMMU DMA remapping isolates attached pass-through devices.
    pub iommu_isolated: bool,
    /// Whether guest memory is encrypted / isolated from sibling tenants.
    pub guest_isolated: bool,
}

/// Validates a [`MicroVmPolicy`] fail-closed.
pub const fn validate_microvm_policy(vm: MicroVmPolicy) -> bool {
    vm.vcpus >= 1
        && vm.vcpus <= MAX_MICROVM_VCPUS
        && vm.mem_mib >= 16
        && vm.mem_mib <= MAX_MICROVM_MEM_MIB
        && vm.seccomp_jailed
        && vm.iommu_isolated
        && vm.guest_isolated
}

/// Cross-tenant GPU/DMA-BUF P2P transfer rejection reasons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmaBufTenantError {
    /// Source and destination tenants do not match and no explicit share token exists.
    CrossTenantDenied,
    /// DMA-BUF IOMMU aperture was empty or overflowed 64-bit address bounds.
    InvalidAperture,
    /// Source and destination DMA-BUF apertures overlapped unexpectedly.
    ApertureOverlap,
    /// Fence epoch had already been revoked or did not advance monotonically.
    StaleFenceEpoch,
}

/// GPU/DMA-BUF P2P fence descriptor for cross-tenant verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmaBufFence {
    /// Owning tenant identifier.
    pub owner_tenant: u64,
    /// Requesting consumer tenant identifier.
    pub peer_tenant: u64,
    /// Base IOVA of the source buffer.
    pub src_iova: u64,
    /// Base IOVA of the destination buffer.
    pub dst_iova: u64,
    /// Transfer length in bytes (must be non-zero).
    pub len: u64,
    /// Active fence epoch.
    pub fence_epoch: u64,
    /// Last revoked epoch (any `fence_epoch <= revoked_epoch` is stale).
    pub revoked_epoch: u64,
}

/// Verifies a DMA-BUF P2P transfer enforces strict tenant isolation, active
/// non-revoked fencing, and non-overlapping checked IOVA apertures.
pub const fn validate_dmabuf_transfer(f: DmaBufFence) -> Result<(), DmaBufTenantError> {
    if f.owner_tenant != f.peer_tenant {
        return Err(DmaBufTenantError::CrossTenantDenied);
    }
    if f.fence_epoch <= f.revoked_epoch {
        return Err(DmaBufTenantError::StaleFenceEpoch);
    }
    if f.len == 0 {
        return Err(DmaBufTenantError::InvalidAperture);
    }
    let Some(src_end) = f.src_iova.checked_add(f.len) else {
        return Err(DmaBufTenantError::InvalidAperture);
    };
    let Some(dst_end) = f.dst_iova.checked_add(f.len) else {
        return Err(DmaBufTenantError::InvalidAperture);
    };
    if f.src_iova < dst_end && f.dst_iova < src_end {
        return Err(DmaBufTenantError::ApertureOverlap);
    }
    Ok(())
}

/// Container breakout attack classes covered by the oracle probe suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakoutKind {
    /// Attempted `userns` UID 0 escalation onto host UID 0.
    UsernsEscape,
    /// Attempted write to cgroup v1/v2 `release_agent` / `notify_on_release`.
    CgroupReleaseAgent,
    /// Attempted symlink escape outside container rootfs.
    SymlinkTraversal,
    /// Attempted read of host `procfs` secrets (`/proc/kcore`, `/proc/sysrq-trigger`).
    ProcfsLeak,
}

/// Input probe state describing whether kernel containment blocked the breakout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BreakoutProbe {
    /// Attack class exercised.
    pub kind: BreakoutKind,
    /// Whether the sandbox kernel enforced the blocking gate (`EPERM`/`EACCES`/`EXDEV`).
    pub blocked_by_kernel: bool,
    /// Whether any host state mutation or secret bytes were observed.
    pub host_state_leaked: bool,
}

/// Result of evaluating a single breakout probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// Probe was denied cleanly with zero host leak.
    Contained,
    /// Probe succeeded or leaked host state (breakout detected).
    BreakoutDetected(BreakoutKind),
}

/// Evaluates a [`BreakoutProbe`] fail-closed.
#[must_use]
pub const fn evaluate_breakout_probe(probe: BreakoutProbe) -> ProbeOutcome {
    if probe.blocked_by_kernel && !probe.host_state_leaked {
        ProbeOutcome::Contained
    } else {
        ProbeOutcome::BreakoutDetected(probe.kind)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn microvm_policy_enforces_bounds_and_isolation() {
        let ok = MicroVmPolicy {
            vcpus: 4,
            mem_mib: 2048,
            seccomp_jailed: true,
            iommu_isolated: true,
            guest_isolated: true,
        };
        assert!(validate_microvm_policy(ok));
        assert!(!validate_microvm_policy(MicroVmPolicy { vcpus: 0, ..ok }));
        assert!(!validate_microvm_policy(MicroVmPolicy {
            iommu_isolated: false,
            ..ok
        }));
    }

    #[test]
    fn dmabuf_fence_blocks_cross_tenant_stale_and_overlap() {
        let ok = DmaBufFence {
            owner_tenant: 7,
            peer_tenant: 7,
            src_iova: 0x10_0000,
            dst_iova: 0x20_0000,
            len: 0x4000,
            fence_epoch: 5,
            revoked_epoch: 4,
        };
        assert_eq!(validate_dmabuf_transfer(ok), Ok(()));
        assert_eq!(
            validate_dmabuf_transfer(DmaBufFence {
                peer_tenant: 8,
                ..ok
            }),
            Err(DmaBufTenantError::CrossTenantDenied)
        );
        assert_eq!(
            validate_dmabuf_transfer(DmaBufFence {
                fence_epoch: 4,
                ..ok
            }),
            Err(DmaBufTenantError::StaleFenceEpoch)
        );
        assert_eq!(
            validate_dmabuf_transfer(DmaBufFence {
                dst_iova: 0x10_2000,
                ..ok
            }),
            Err(DmaBufTenantError::ApertureOverlap)
        );
    }

    #[test]
    fn breakout_probes_detect_any_unblocked_or_leaked_attempt() {
        assert_eq!(
            evaluate_breakout_probe(BreakoutProbe {
                kind: BreakoutKind::CgroupReleaseAgent,
                blocked_by_kernel: true,
                host_state_leaked: false,
            }),
            ProbeOutcome::Contained
        );
        assert_eq!(
            evaluate_breakout_probe(BreakoutProbe {
                kind: BreakoutKind::UsernsEscape,
                blocked_by_kernel: false,
                host_state_leaked: false,
            }),
            ProbeOutcome::BreakoutDetected(BreakoutKind::UsernsEscape)
        );
        assert_eq!(
            evaluate_breakout_probe(BreakoutProbe {
                kind: BreakoutKind::ProcfsLeak,
                blocked_by_kernel: true,
                host_state_leaked: true,
            }),
            ProbeOutcome::BreakoutDetected(BreakoutKind::ProcfsLeak)
        );
    }
}
