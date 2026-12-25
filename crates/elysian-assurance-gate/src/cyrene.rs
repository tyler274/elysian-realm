//! Stage-2 headless Cyrene workstation readiness contract (`DAB-659`, `DAB-1213`).

use alloc::string::{String, ToString};

use crate::domains::{GateError, is_valid_ticket_id};

/// Minimum RAM required for Stage-2 headless Cyrene workstation readiness (GiB).
pub const MIN_CYRENE_MEM_GIB: u32 = 32;

/// Minimum root ZFS pool size required for Stage-2 readiness (GiB).
pub const MIN_CYRENE_POOL_GIB: u32 = 128;

/// All-ones hot-unplug / bus-fault sentinel for 32-bit BAR/MMIO reads.
pub const MMIO_POISON_32: u32 = 0xFFFF_FFFF;

/// All-ones hot-unplug / bus-fault sentinel for 16-bit PCI vendor ID reads.
pub const PCI_VENDOR_POISON_16: u16 = 0xFFFF;

/// Hardware, firmware, and security posture inputs for Cyrene Stage-2 readiness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CyreneWorkstationProfile {
    /// AMD Zen 5 CPU bring-up complete.
    pub cpu_zen5_ready: bool,
    /// Dual-GPU (RTX 4090 + AMD 610M iGPU) bring-up complete.
    pub dual_gpu_rtx4090_igpu_ready: bool,
    /// NVMe ZFS root pool online and healthy.
    pub nvme_zfs_root_ready: bool,
    /// Wired RTL8126 or MediaTek MT7925 Wi-Fi 7 uplink operational.
    pub nic_rtl8126_or_wifi7_ready: bool,
    /// UEFI Secure Boot enforcing custom PK/KEK/db.
    pub secure_boot_enforcing: bool,
    /// TPM 2.0 measured boot active with sealed PCR policy.
    pub tpm2_measured_boot: bool,
    /// Hardware IOMMU / DMA remapping isolation active.
    pub iommu_isolation_active: bool,
    /// Headless serial console available for unattended triage.
    pub serial_headless_console: bool,
    /// Signed SSH administrative access ready.
    pub ssh_signed_admin_ready: bool,
    /// Pre-flight MMIO/BAR poison check passed.
    pub mmio_bar_poison_checked: bool,
    /// Observed usable RAM in GiB.
    pub mem_gib: u32,
    /// Observed root ZFS pool capacity in GiB.
    pub root_pool_gib: u32,
    /// Raw PCI vendor ID probe value (must not be [`PCI_VENDOR_POISON_16`]).
    pub pci_vendor_id_read: u16,
    /// Raw BAR0 32-bit probe value (must not be [`MMIO_POISON_32`]).
    pub bar0_read_u32: u32,
}

/// Specific reason Stage-2 headless Cyrene readiness failed closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CyreneFailure {
    /// PCI vendor ID or BAR0 read returned all-ones hot-unplug / bus-fault poison.
    MmioPoison,
    /// Security posture requirement (Secure Boot, TPM 2.0, IOMMU, or poison check) failed.
    SecurityPostureIncomplete,
    /// Headless administration requirement (serial console or signed SSH) failed.
    HeadlessAccessIncomplete,
    /// Memory or root ZFS pool capacity is below Stage-2 minimum threshold.
    InsufficientCapacity,
    /// One or more physical hardware bring-up flags are incomplete without a blocker ticket.
    HardwareBringupIncomplete,
}

impl CyreneFailure {
    /// Stable lowercase identifier emitted in JSON summaries.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MmioPoison => "mmio_poison",
            Self::SecurityPostureIncomplete => "security_posture_incomplete",
            Self::HeadlessAccessIncomplete => "headless_access_incomplete",
            Self::InsufficientCapacity => "insufficient_capacity",
            Self::HardwareBringupIncomplete => "hardware_bringup_incomplete",
        }
    }
}

/// Outcome of evaluating a [`CyreneWorkstationProfile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CyreneReadiness {
    /// Workstation satisfies all security, poison, capacity, access, and hardware gates.
    Ready,
    /// Workstation failed a mandatory gate.
    NotReady {
        /// Specific fail-closed reason.
        reason: CyreneFailure,
    },
    /// Security/poison/capacity/access gates passed, and physical hardware bring-up
    /// is explicitly tracked by a canonical blocker ticket.
    HardwareBlocked {
        /// Canonical blocker ticket identifier (`DAB-<digits>`).
        ticket: String,
    },
}

impl CyreneReadiness {
    /// Returns `true` strictly for [`CyreneReadiness::Ready`].
    #[inline]
    #[must_use]
    pub const fn is_ready(&self) -> bool {
        matches!(self, Self::Ready)
    }
}

/// Pure arithmetic poison/security/capacity checker shared with Kani and Verus.
///
/// Returns `Some(CyreneFailure)` whenever a non-deferrable check fails.
#[inline]
#[must_use]
pub const fn check_cyrene_non_deferrable(
    profile: &CyreneWorkstationProfile,
) -> Option<CyreneFailure> {
    if profile.pci_vendor_id_read == PCI_VENDOR_POISON_16
        || profile.bar0_read_u32 == MMIO_POISON_32
        || profile.pci_vendor_id_read == 0
    {
        return Some(CyreneFailure::MmioPoison);
    }
    if !profile.secure_boot_enforcing
        || !profile.tpm2_measured_boot
        || !profile.iommu_isolation_active
        || !profile.mmio_bar_poison_checked
    {
        return Some(CyreneFailure::SecurityPostureIncomplete);
    }
    if !profile.serial_headless_console || !profile.ssh_signed_admin_ready {
        return Some(CyreneFailure::HeadlessAccessIncomplete);
    }
    if profile.mem_gib < MIN_CYRENE_MEM_GIB || profile.root_pool_gib < MIN_CYRENE_POOL_GIB {
        return Some(CyreneFailure::InsufficientCapacity);
    }
    None
}

/// Evaluates Stage-2 headless Cyrene workstation readiness fail-closed.
///
/// Poison, security posture, headless access, and capacity failures can NEVER be
/// masked by `pending_hw_ticket`. Only incomplete hardware bring-up flags may
/// map to [`CyreneReadiness::HardwareBlocked`] when a valid canonical ticket ID
/// is supplied.
pub fn evaluate_cyrene_stage2(
    profile: &CyreneWorkstationProfile,
    pending_hw_ticket: Option<&str>,
) -> Result<CyreneReadiness, GateError> {
    if let Some(reason) = check_cyrene_non_deferrable(profile) {
        return Ok(CyreneReadiness::NotReady { reason });
    }
    let hw_all_ready = profile.cpu_zen5_ready
        && profile.dual_gpu_rtx4090_igpu_ready
        && profile.nvme_zfs_root_ready
        && profile.nic_rtl8126_or_wifi7_ready;
    if hw_all_ready {
        return Ok(CyreneReadiness::Ready);
    }
    match pending_hw_ticket {
        Some(ticket) => {
            if !is_valid_ticket_id(ticket) {
                return Err(GateError::InvalidTicketId);
            }
            Ok(CyreneReadiness::HardwareBlocked {
                ticket: ticket.to_string(),
            })
        }
        None => Ok(CyreneReadiness::NotReady {
            reason: CyreneFailure::HardwareBringupIncomplete,
        }),
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    fn ready_profile() -> CyreneWorkstationProfile {
        CyreneWorkstationProfile {
            cpu_zen5_ready: true,
            dual_gpu_rtx4090_igpu_ready: true,
            nvme_zfs_root_ready: true,
            nic_rtl8126_or_wifi7_ready: true,
            secure_boot_enforcing: true,
            tpm2_measured_boot: true,
            iommu_isolation_active: true,
            serial_headless_console: true,
            ssh_signed_admin_ready: true,
            mmio_bar_poison_checked: true,
            mem_gib: 64,
            root_pool_gib: 2048,
            pci_vendor_id_read: 0x10DE,
            bar0_read_u32: 0xFC00_0000,
        }
    }

    #[test]
    fn poison_and_security_cannot_be_masked_as_hw_blocked() {
        let p = ready_profile();
        assert_eq!(evaluate_cyrene_stage2(&p, None), Ok(CyreneReadiness::Ready));

        let poisoned = CyreneWorkstationProfile {
            bar0_read_u32: MMIO_POISON_32,
            dual_gpu_rtx4090_igpu_ready: false,
            ..p
        };
        assert_eq!(
            evaluate_cyrene_stage2(&poisoned, Some("DAB-638")),
            Ok(CyreneReadiness::NotReady {
                reason: CyreneFailure::MmioPoison,
            })
        );

        let no_tpm = CyreneWorkstationProfile {
            tpm2_measured_boot: false,
            dual_gpu_rtx4090_igpu_ready: false,
            ..p
        };
        assert_eq!(
            evaluate_cyrene_stage2(&no_tpm, Some("DAB-638")),
            Ok(CyreneReadiness::NotReady {
                reason: CyreneFailure::SecurityPostureIncomplete,
            })
        );

        let pending_hw = CyreneWorkstationProfile {
            dual_gpu_rtx4090_igpu_ready: false,
            ..p
        };
        assert_eq!(
            evaluate_cyrene_stage2(&pending_hw, Some("DAB-638")),
            Ok(CyreneReadiness::HardwareBlocked {
                ticket: "DAB-638".to_string(),
            })
        );
        assert_eq!(
            evaluate_cyrene_stage2(&pending_hw, None),
            Ok(CyreneReadiness::NotReady {
                reason: CyreneFailure::HardwareBringupIncomplete,
            })
        );
        assert_eq!(
            evaluate_cyrene_stage2(&pending_hw, Some("bad")),
            Err(GateError::InvalidTicketId)
        );
    }
}
