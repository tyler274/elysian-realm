//! 4-point `M46` VMM parity and security audit evaluator (`DAB-1948`).

use elysian_vmm::ElysianVmm;
use elysian_vmm::backend::{is_allowed_pci_id, is_safe_rpc_socket_path};

use crate::VmmParitySubsystem;
use crate::gfx::{GfxCapset, checked_resource_bytes, is_capset_allowed};
use crate::pflash::{FlashLockMode, pflash_write_permitted};
use crate::xhci::dma_range_valid;

/// Status of an individual audit check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditStatus {
    /// Verified cleanly in the pure-safe model.
    Pass,
    /// Requires live KVM / physical silicon / passthrough validation.
    DeferredHardware,
    /// Failed an invariant check.
    Fail,
}

/// One finding in the 4-point `M46` audit report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditPoint {
    /// Short stable identifier (`M46-A1` .. `M46-A4`).
    pub id: &'static str,
    /// Human-readable audit domain.
    pub title: &'static str,
    /// Outcome status.
    pub status: AuditStatus,
    /// Concise evidence or deferral note.
    pub note: &'static str,
}

/// Complete 4-point `M46` audit report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditReport {
    /// Evaluated audit points.
    pub points: [AuditPoint; 4],
}

impl AuditReport {
    /// Returns `true` if zero points returned [`AuditStatus::Fail`].
    #[must_use]
    pub fn passed_model_checks(&self) -> bool {
        self.points.iter().all(|p| p.status != AuditStatus::Fail)
    }
}

/// Evaluates the 4-point `M46` parity & security audit against a live model pair.
#[must_use]
pub fn evaluate_m46_audit(vmm: &ElysianVmm, parity: &VmmParitySubsystem) -> AuditReport {
    let p1_ok = !is_allowed_pci_id("144d:a80a")
        && !is_allowed_pci_id("144d:a80c")
        && is_safe_rpc_socket_path("/run/elysian-subhost/vmm-rpc.sock")
        && !is_safe_rpc_socket_path("/tmp/escape.sock")
        && vmm.has_ssh_hostfwd(vmm.config().ssh_port.unwrap_or(2222));

    let p2_ok = !is_capset_allowed(GfxCapset::UnsafeHostRaw as u32)
        && is_capset_allowed(GfxCapset::Virgl2d as u32)
        && checked_resource_bytes(u32::MAX, u32::MAX, 4).is_none()
        && !dma_range_valid(u64::MAX - 8, 64, 1024 * 1024)
        && !dma_range_valid(0, 512, 1024 * 1024);

    let p3_ok = !pflash_write_permitted(FlashLockMode::SmmOnly, false, false)
        && pflash_write_permitted(FlashLockMode::SmmOnly, true, false)
        && !pflash_write_permitted(FlashLockMode::LockedDown, true, false)
        && !pflash_write_permitted(FlashLockMode::Unlocked, true, true)
        && !parity.latch.snapshot().audit_failed;

    AuditReport {
        points: [
            AuditPoint {
                id: "M46-A1",
                title: "Storage denylist, RPC socket confinement, and loopback hostfwd",
                status: if p1_ok {
                    AuditStatus::Pass
                } else {
                    AuditStatus::Fail
                },
                note: "144d:a80a/144d:a80c denied; /run/elysian-subhost/ enforced",
            },
            AuditPoint {
                id: "M46-A2",
                title: "GPU capset allowlist, overflow checks, and xHCI DMA bounds",
                status: if p2_ok {
                    AuditStatus::Pass
                } else {
                    AuditStatus::Fail
                },
                note: "UnsafeHostRaw denied; checked_mul and checked_add reject wraps",
            },
            AuditPoint {
                id: "M46-A3",
                title: "SMM pflash write gating and absorbing lock-down latch",
                status: if p3_ok {
                    AuditStatus::Pass
                } else {
                    AuditStatus::Fail
                },
                note: "Non-SMM writes and post-lockdown SMM writes fail closed",
            },
            AuditPoint {
                id: "M46-A4",
                title: "Live KVM vCPU ioctl boot, real GPU passthrough, and host USB silicon",
                status: AuditStatus::DeferredHardware,
                note: "Requires live KVM loop and target bare-metal silicon testbed",
            },
        ],
    }
}
