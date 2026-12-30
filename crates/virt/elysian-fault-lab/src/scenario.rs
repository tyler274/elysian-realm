//! Fault-injection scenarios: hard power-cut replay bounds, PCIe surprise-pull,
//! MMIO poison checks, and validated nested `L2`-in-`L1` fault plans composing
//! [`elysian_nested_virt_oracle`].

use elysian_nested_virt_oracle::{
    GuestAuditVerdict, GuestProfile, HypervisorBackend, MMIO_POISON_32, MMIO_POISON_64, NestedCaps,
    PhysRange, check_l1_l2_dma_isolation, check_nested_mmio_read_u32, check_nested_mmio_read_u64,
    negotiate_l2_caps, validate_guest_profile,
};

use crate::blkdebug::FaultLabError;

/// Maximum number of ordered fault steps accepted in one campaign schedule.
pub const MAX_FAULT_STEPS: usize = 64;

/// Supported fault-injection classes inside the nested `L1`/`L2` lab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultKind {
    /// QMP `blkdebug` NVMe read/write/flush error injection.
    NvmeBlkdebugEio,
    /// Immediate simulated hard power-cut with post-reboot replay check.
    HardPowerCut,
    /// PCIe surprise-removal / hot-unplug event.
    PcieSurprisePull,
    /// 32-bit all-ones MMIO poison read (`0xFFFF_FFFF`).
    MmioPoison32,
    /// 64-bit all-ones MMIO poison read (`0xFFFF_FFFF_FFFF_FFFF`).
    MmioPoison64,
}

/// Durable-checkpoint snapshot captured immediately before a simulated power-cut.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PowerCutPoint {
    /// Highest transaction sequence number issued before the cut.
    pub seq_id: u64,
    /// Highest durably flushed checkpoint sequence number (`<= seq_id`).
    pub checkpoint_seq: u64,
    /// Number of uncommitted dirty 512-byte sectors discarded by the cut.
    pub dirty_sectors: u64,
}

/// Validates post-power-cut replay sequence monotonicity.
///
/// Requires `checkpoint_seq <= seq_id` and `checkpoint_seq <= replayed_seq <= seq_id`
/// so recovery can neither lose committed checkpoints nor fabricate transactions.
pub const fn validate_power_cut_replay(
    point: PowerCutPoint,
    replayed_seq: u64,
) -> Result<(), FaultLabError> {
    if point.checkpoint_seq > point.seq_id {
        return Err(FaultLabError::ReplayBoundsViolation);
    }
    if replayed_seq < point.checkpoint_seq || replayed_seq > point.seq_id {
        return Err(FaultLabError::ReplayBoundsViolation);
    }
    Ok(())
}

/// Evaluates an MMIO read value under `DAB-1213` fault injection, delegating
/// directly to [`elysian_nested_virt_oracle`]'s poison checkers.
pub const fn evaluate_mmio_fault_injection(
    kind: FaultKind,
    raw_val: u64,
) -> Result<u64, FaultLabError> {
    match kind {
        FaultKind::MmioPoison32 => match check_nested_mmio_read_u32(raw_val as u32) {
            Ok(v) => Ok(v as u64),
            Err(err) => Err(FaultLabError::Oracle(err)),
        },
        FaultKind::MmioPoison64 => match check_nested_mmio_read_u64(raw_val) {
            Ok(v) => Ok(v),
            Err(err) => Err(FaultLabError::Oracle(err)),
        },
        FaultKind::PcieSurprisePull => {
            if raw_val == MMIO_POISON_32 as u64 || raw_val == MMIO_POISON_64 {
                Err(FaultLabError::Oracle(
                    elysian_nested_virt_oracle::OracleError::MmioPoison,
                ))
            } else {
                Ok(raw_val)
            }
        }
        FaultKind::NvmeBlkdebugEio | FaultKind::HardPowerCut => Ok(raw_val),
    }
}

/// Validated plan for executing fault-injection campaigns against an `L2` guest
/// nested inside an `L1` sub-host, reusing [`elysian_nested_virt_oracle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NestedL2FaultPlan {
    /// Active hypervisor backend negotiated between `L0` and `L1`.
    pub backend: HypervisorBackend,
    /// Capabilities exposed to `L2`.
    pub l2_caps: NestedCaps,
    /// Verdict from validating the `L2` guest profile.
    pub guest_verdict: GuestAuditVerdict,
    /// Disjoint `L0` host physical range.
    pub l0_range: PhysRange,
    /// Disjoint `L1` sub-host physical range.
    pub l1_range: PhysRange,
    /// Disjoint `L2` nested guest physical range.
    pub l2_range: PhysRange,
    /// `L2` DMA window contained wholly inside `l2_range`.
    pub l2_dma: PhysRange,
}

impl NestedL2FaultPlan {
    /// Negotiates `L2` capabilities, validates the guest profile, and proves
    /// `L0`/`L1`/`L2` memory and DMA isolation before any fault step runs.
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        l0_caps: NestedCaps,
        l1_caps: NestedCaps,
        depth: u8,
        guest: GuestProfile,
        max_vcpus: u16,
        max_ram_mib: u64,
        l0_range: PhysRange,
        l1_range: PhysRange,
        l2_range: PhysRange,
        l2_dma: PhysRange,
    ) -> Result<Self, FaultLabError> {
        let l2_caps = negotiate_l2_caps(l0_caps, l1_caps, depth)?;
        let guest_verdict = validate_guest_profile(guest, l2_caps, max_vcpus, max_ram_mib)?;
        check_l1_l2_dma_isolation(l0_range, l1_range, l2_range, l2_dma)?;
        Ok(Self {
            backend: l2_caps.backend,
            l2_caps,
            guest_verdict,
            l0_range,
            l1_range,
            l2_range,
            l2_dma,
        })
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use elysian_nested_virt_oracle::{GuestOsKind, OracleError};

    #[test]
    fn power_cut_mmio_poison_and_nested_plan_fail_closed() {
        let pt = PowerCutPoint {
            seq_id: 42,
            checkpoint_seq: 40,
            dirty_sectors: 16,
        };
        assert_eq!(validate_power_cut_replay(pt, 40), Ok(()));
        assert_eq!(validate_power_cut_replay(pt, 41), Ok(()));
        assert_eq!(validate_power_cut_replay(pt, 42), Ok(()));
        assert_eq!(
            validate_power_cut_replay(pt, 39),
            Err(FaultLabError::ReplayBoundsViolation)
        );
        assert_eq!(
            validate_power_cut_replay(pt, 43),
            Err(FaultLabError::ReplayBoundsViolation)
        );

        assert_eq!(
            evaluate_mmio_fault_injection(FaultKind::MmioPoison32, MMIO_POISON_32 as u64),
            Err(FaultLabError::Oracle(OracleError::MmioPoison))
        );
        assert_eq!(
            evaluate_mmio_fault_injection(FaultKind::MmioPoison64, MMIO_POISON_64),
            Err(FaultLabError::Oracle(OracleError::MmioPoison))
        );
        assert_eq!(
            evaluate_mmio_fault_injection(FaultKind::PcieSurprisePull, MMIO_POISON_32 as u64),
            Err(FaultLabError::Oracle(OracleError::MmioPoison))
        );
        assert_eq!(
            evaluate_mmio_fault_injection(FaultKind::MmioPoison32, 0x1234),
            Ok(0x1234)
        );

        let caps = NestedCaps {
            backend: HypervisorBackend::AmdSvm,
            nested_paging: true,
            iommu_passthrough: true,
            virtual_irq_accel: true,
            tso_mode: false,
            cet_shadow_stack_virt: true,
            confidential_vm: false,
            max_depth: 2,
        };
        let guest = GuestProfile {
            os: GuestOsKind::Elysia,
            backend: HypervisorBackend::AmdSvm,
            vcpus: 4,
            ram_mib: 4096,
            require_nested_paging: true,
            require_confidential_vm: false,
            require_cet_shadow_stack: false,
            secure_boot_enforcing: true,
            tpm2_attached: true,
            target_depth: 2,
        };
        let l0 = PhysRange::from_start_len(0x0010_0000, 0x0010_0000).unwrap();
        let l1 = PhysRange::from_start_len(0x0100_0000, 0x0010_0000).unwrap();
        let l2 = PhysRange::from_start_len(0x0200_0000, 0x0010_0000).unwrap();
        let dma = PhysRange::from_start_len(0x0201_0000, 0x0000_2000).unwrap();
        let plan =
            NestedL2FaultPlan::build(caps, caps, 2, guest, 16, 32768, l0, l1, l2, dma).unwrap();
        assert_eq!(plan.backend, HypervisorBackend::AmdSvm);
        assert_eq!(plan.l2_dma, dma);

        // DMA pointing into L1 memory is rejected fail-closed.
        assert_eq!(
            NestedL2FaultPlan::build(caps, caps, 2, guest, 16, 32768, l0, l1, l2, l1),
            Err(FaultLabError::Oracle(OracleError::DmaOutOfBounds))
        );
    }
}
