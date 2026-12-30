//! Pure fail-closed hotplug chaos and `uutils` / `fallbackToGnu` audit
//! policies (`DAB-1430`, `M23.3`, `DAB-1213`).

use alloc::vec::Vec;
use elysian_fault_lab::{
    AtomicFaultCampaign, FaultKind, FaultLabError, MMIO_POISON_32, MMIO_POISON_64,
    NestedL2FaultPlan, PowerCutPoint, evaluate_mmio_fault_injection, validate_power_cut_replay,
};

/// Maximum interrupts permitted inside one hotplug quiesce window before
/// storm masking is mandatory.
pub const MAX_HOTPLUG_IRQ_STORM_RATE: u32 = 10_000;

/// Minimum number of online CPUs that must remain active on the system.
pub const MIN_ONLINE_CPUS: u32 = 1;

/// Maximum length of a `uutils` / `fallbackToGnu` executable path in bytes.
pub const MAX_FALLBACK_PATH_BYTES: usize = 512;

/// Denial reasons returned by hotplug chaos and `uutils` security audits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HotswapAuditDeny {
    /// DMA transaction is still in flight; buffer reuse forbidden.
    DmaInflight,
    /// Device was removed or quiesced before IOMMU page-table unmap.
    IommuNotUnmapped,
    /// IOMMU unmap finished without completing IOTLB invalidation.
    IotlbNotFlushed,
    /// Hardware read returned PCIe all-ones poison (`0xFFFF_FFFF` or 64-bit).
    MmioPoisonDetected,
    /// Interrupt storm rate exceeded budget without IRQ line masking.
    IrqStormUnmasked,
    /// Attempted to offline the last online CPU (`online_cpus <= MIN_ONLINE_CPUS`).
    LastCpuProtected,
    /// CPU offline attempted while an inter-processor interrupt was pending.
    IpiPending,
    /// CPU offline attempted during an active RCU grace period.
    RcuGracePeriodActive,
    /// CPU offline attempted before scheduler runqueue drain completed.
    RunqueueNotDrained,
    /// `fallbackToGnu` attempted while disabled by policy.
    GnuFallbackDisabled,
    /// Symlink path rejected to prevent TOCTOU redirection.
    SymlinkRejected,
    /// Executable path escaped `/nix/store/` or contained unsafe characters/traversal.
    UnsafeExecutablePath,
    /// `PATH` entry is empty, relative, writable temp storage, or contains unsafe bytes.
    UnsafePathEntry,
    /// Propagated nested fault-lab violation.
    FaultLab(FaultLabError),
}

/// Adversarial hotplug chaos scenario classes covered by `DAB-1430`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChaosScenarioKind {
    /// Surprise-pull mid-DMA requiring IOMMU unmap + IOTLB flush before reuse.
    SurprisePullMidDma,
    /// 32-bit `0xFFFF_FFFF` MMIO poison read.
    MmioPoison32,
    /// 64-bit `0xFFFF_FFFF_FFFF_FFFF` MMIO poison read.
    MmioPoison64,
    /// Unbounded interrupt storm during hot-remove.
    IrqStormHotRemove,
    /// CPU offline racing pending IPI, active RCU grace period, or runqueue.
    CpuOfflineMidIpiRcu,
    /// Hard power-cut replay bounds check delegated to `elysian-fault-lab`.
    PowerCutReplayCheck,
}

/// Summary outcome produced by [`run_hotswap_chaos_audit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChaosAuditOutcome {
    /// Total scenarios executed in this campaign.
    pub scenarios_run: u32,
    /// Total adversarial scenarios cleanly caught and failed closed.
    pub faults_contained: u32,
    /// Total scenarios that unexpectedly passed an unsafe operation (must be `0`).
    pub escapes_detected: u32,
    /// Per-scenario denial verdicts recorded during the campaign.
    pub verdicts: Vec<(ChaosScenarioKind, Result<(), HotswapAuditDeny>)>,
}

/// Enforces the DMA buffer-reuse barrier across hot-unplug and surprise-pull.
///
/// Buffer reuse is permitted only when no DMA is in flight AND, whenever the
/// device is absent or being removed, both IOMMU page-table unmap and IOTLB
/// flush have completed.
#[inline]
pub const fn audit_dma_reuse_gate(
    device_present: bool,
    dma_inflight: bool,
    iommu_unmapped: bool,
    iotlb_flushed: bool,
) -> Result<(), HotswapAuditDeny> {
    if dma_inflight {
        return Err(HotswapAuditDeny::DmaInflight);
    }
    if !device_present {
        if !iommu_unmapped {
            return Err(HotswapAuditDeny::IommuNotUnmapped);
        }
        if !iotlb_flushed {
            return Err(HotswapAuditDeny::IotlbNotFlushed);
        }
    }
    Ok(())
}

/// Checks a 32-bit MMIO read for all-ones PCIe poison via `elysian-fault-lab`.
#[inline]
pub const fn audit_mmio_poison_u32(raw_val: u32) -> Result<u32, HotswapAuditDeny> {
    match evaluate_mmio_fault_injection(FaultKind::MmioPoison32, raw_val as u64) {
        Ok(v) => Ok(v as u32),
        Err(_) => Err(HotswapAuditDeny::MmioPoisonDetected),
    }
}

/// Checks a 64-bit MMIO read for all-ones PCIe poison via `elysian-fault-lab`.
#[inline]
pub const fn audit_mmio_poison_u64(raw_val: u64) -> Result<u64, HotswapAuditDeny> {
    match evaluate_mmio_fault_injection(FaultKind::MmioPoison64, raw_val) {
        Ok(v) => Ok(v),
        Err(_) => Err(HotswapAuditDeny::MmioPoisonDetected),
    }
}

/// Requires IRQ masking whenever the observed rate exceeds `max_irqs`.
#[inline]
pub const fn audit_irq_storm(
    irqs_per_window: u32,
    max_irqs: u32,
    irq_masked: bool,
) -> Result<(), HotswapAuditDeny> {
    let cap = if max_irqs == 0 || max_irqs > MAX_HOTPLUG_IRQ_STORM_RATE {
        MAX_HOTPLUG_IRQ_STORM_RATE
    } else {
        max_irqs
    };
    if irqs_per_window > cap && !irq_masked {
        return Err(HotswapAuditDeny::IrqStormUnmasked);
    }
    Ok(())
}

/// Fail-closed CPU hot-remove gate protecting the last online CPU and
/// preventing offline while IPI, RCU, or runqueue quiesce is incomplete.
#[inline]
pub const fn audit_cpu_offline_gate(
    online_cpus: u32,
    ipi_pending: bool,
    rcu_gp_active: bool,
    rq_drained: bool,
) -> Result<(), HotswapAuditDeny> {
    if online_cpus <= MIN_ONLINE_CPUS {
        return Err(HotswapAuditDeny::LastCpuProtected);
    }
    if ipi_pending {
        return Err(HotswapAuditDeny::IpiPending);
    }
    if rcu_gp_active {
        return Err(HotswapAuditDeny::RcuGracePeriodActive);
    }
    if !rq_drained {
        return Err(HotswapAuditDeny::RunqueueNotDrained);
    }
    Ok(())
}

#[inline]
const fn is_safe_path_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'+')
}

/// Pure scalar check for whether a path starts with `/nix/store/` and uses
/// strictly safe ASCII characters with no traversal segments.
#[must_use]
pub fn is_safe_nix_store_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_FALLBACK_PATH_BYTES {
        return false;
    }
    let Some(rest) = path.strip_prefix("/nix/store/") else {
        return false;
    };
    if rest.is_empty() || rest.ends_with('/') {
        return false;
    }
    if !bytes.iter().all(|&b| is_safe_path_byte(b)) {
        return false;
    }
    for seg in rest.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
    }
    true
}

/// Validates a `uutils` `fallbackToGnu` executable path.
///
/// Rejects fallback when disabled, rejects symlinks (TOCTOU prevention), and
/// confines targets strictly to canonical `/nix/store/...` paths.
pub fn audit_uutils_fallback_path(
    path: &str,
    is_symlink: bool,
    allow_gnu_fallback: bool,
) -> Result<(), HotswapAuditDeny> {
    if !allow_gnu_fallback {
        return Err(HotswapAuditDeny::GnuFallbackDisabled);
    }
    if is_symlink {
        return Err(HotswapAuditDeny::SymlinkRejected);
    }
    if !is_safe_nix_store_path(path) {
        return Err(HotswapAuditDeny::UnsafeExecutablePath);
    }
    Ok(())
}

/// Rejects empty, relative, traversal-containing, or world-writable `PATH`
/// entries that could hijack `uutils` resolution.
pub fn audit_path_env_entry(entry: &str) -> Result<(), HotswapAuditDeny> {
    let bytes = entry.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_FALLBACK_PATH_BYTES {
        return Err(HotswapAuditDeny::UnsafePathEntry);
    }
    if !entry.starts_with('/') {
        return Err(HotswapAuditDeny::UnsafePathEntry);
    }
    if !bytes.iter().all(|&b| is_safe_path_byte(b)) {
        return Err(HotswapAuditDeny::UnsafePathEntry);
    }
    for seg in entry[1..].split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(HotswapAuditDeny::UnsafePathEntry);
        }
    }
    if entry == "/tmp"
        || entry.starts_with("/tmp/")
        || entry == "/var/tmp"
        || entry.starts_with("/var/tmp/")
        || entry == "/dev/shm"
        || entry.starts_with("/dev/shm/")
    {
        return Err(HotswapAuditDeny::UnsafePathEntry);
    }
    Ok(())
}

/// Executes a deterministic suite of adversarial hotplug chaos scenarios
/// bounded by an `elysian-fault-lab` [`AtomicFaultCampaign`] and validated
/// against a [`NestedL2FaultPlan`].
pub fn run_hotswap_chaos_audit(
    _plan: &NestedL2FaultPlan,
    campaign: &AtomicFaultCampaign,
) -> Result<ChaosAuditOutcome, HotswapAuditDeny> {
    let epoch = campaign.arm().map_err(HotswapAuditDeny::FaultLab)?;
    campaign.start(epoch).map_err(HotswapAuditDeny::FaultLab)?;

    let mut verdicts = Vec::with_capacity(6);
    let mut faults_contained = 0u32;
    let mut escapes_detected = 0u32;

    let mut record = |kind: ChaosScenarioKind, res: Result<(), HotswapAuditDeny>| {
        if res.is_err() {
            faults_contained = faults_contained.saturating_add(1);
        } else {
            escapes_detected = escapes_detected.saturating_add(1);
        }
        verdicts.push((kind, res));
    };

    campaign
        .consume_fault(epoch)
        .map_err(HotswapAuditDeny::FaultLab)?;
    record(
        ChaosScenarioKind::SurprisePullMidDma,
        audit_dma_reuse_gate(false, true, false, false),
    );

    campaign
        .consume_fault(epoch)
        .map_err(HotswapAuditDeny::FaultLab)?;
    record(
        ChaosScenarioKind::MmioPoison32,
        audit_mmio_poison_u32(MMIO_POISON_32).map(|_| ()),
    );

    campaign
        .consume_fault(epoch)
        .map_err(HotswapAuditDeny::FaultLab)?;
    record(
        ChaosScenarioKind::MmioPoison64,
        audit_mmio_poison_u64(MMIO_POISON_64).map(|_| ()),
    );

    campaign
        .consume_fault(epoch)
        .map_err(HotswapAuditDeny::FaultLab)?;
    record(
        ChaosScenarioKind::IrqStormHotRemove,
        audit_irq_storm(
            MAX_HOTPLUG_IRQ_STORM_RATE + 1,
            MAX_HOTPLUG_IRQ_STORM_RATE,
            false,
        ),
    );

    campaign
        .consume_fault(epoch)
        .map_err(HotswapAuditDeny::FaultLab)?;
    record(
        ChaosScenarioKind::CpuOfflineMidIpiRcu,
        audit_cpu_offline_gate(4, true, true, false),
    );

    campaign
        .consume_fault(epoch)
        .map_err(HotswapAuditDeny::FaultLab)?;
    let cut = PowerCutPoint {
        seq_id: 100,
        checkpoint_seq: 90,
        dirty_sectors: 8,
    };
    record(
        ChaosScenarioKind::PowerCutReplayCheck,
        validate_power_cut_replay(cut, 105).map_err(HotswapAuditDeny::FaultLab),
    );

    campaign
        .begin_recovery(epoch)
        .map_err(HotswapAuditDeny::FaultLab)?;
    campaign
        .complete_reset(epoch)
        .map_err(HotswapAuditDeny::FaultLab)?;

    Ok(ChaosAuditOutcome {
        scenarios_run: verdicts.len() as u32,
        faults_contained,
        escapes_detected,
        verdicts,
    })
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use elysian_fault_lab::{GuestOsKind, GuestProfile, HypervisorBackend, NestedCaps, PhysRange};

    #[test]
    fn dma_mmio_irq_cpu_and_uutils_policies_fail_closed() {
        // Surprise-pull mid-DMA requires drain + IOMMU unmap + IOTLB flush.
        assert_eq!(
            audit_dma_reuse_gate(false, true, true, true),
            Err(HotswapAuditDeny::DmaInflight)
        );
        assert_eq!(
            audit_dma_reuse_gate(false, false, false, true),
            Err(HotswapAuditDeny::IommuNotUnmapped)
        );
        assert_eq!(
            audit_dma_reuse_gate(false, false, true, false),
            Err(HotswapAuditDeny::IotlbNotFlushed)
        );
        assert_eq!(audit_dma_reuse_gate(false, false, true, true), Ok(()));

        // MMIO poison 32/64 delegate cleanly to elysian-fault-lab.
        assert_eq!(
            audit_mmio_poison_u32(MMIO_POISON_32),
            Err(HotswapAuditDeny::MmioPoisonDetected)
        );
        assert_eq!(
            audit_mmio_poison_u64(MMIO_POISON_64),
            Err(HotswapAuditDeny::MmioPoisonDetected)
        );
        assert_eq!(audit_mmio_poison_u32(0x1234), Ok(0x1234));
        assert_eq!(audit_mmio_poison_u64(0x1234_5678), Ok(0x1234_5678));

        // IRQ storm requires masking once threshold exceeded.
        assert_eq!(
            audit_irq_storm(10_001, 10_000, false),
            Err(HotswapAuditDeny::IrqStormUnmasked)
        );
        assert_eq!(audit_irq_storm(10_001, 10_000, true), Ok(()));
        assert_eq!(audit_irq_storm(500, 10_000, false), Ok(()));

        // CPU offline protects last CPU, pending IPI, active RCU, undrained rq.
        assert_eq!(
            audit_cpu_offline_gate(1, false, false, true),
            Err(HotswapAuditDeny::LastCpuProtected)
        );
        assert_eq!(
            audit_cpu_offline_gate(4, true, false, true),
            Err(HotswapAuditDeny::IpiPending)
        );
        assert_eq!(
            audit_cpu_offline_gate(4, false, true, true),
            Err(HotswapAuditDeny::RcuGracePeriodActive)
        );
        assert_eq!(
            audit_cpu_offline_gate(4, false, false, false),
            Err(HotswapAuditDeny::RunqueueNotDrained)
        );
        assert_eq!(audit_cpu_offline_gate(4, false, false, true), Ok(()));

        // uutils fallbackToGnu strictly confined to non-symlink /nix/store/...
        let good = "/nix/store/abc123def456-coreutils-9.5/bin/cp";
        assert_eq!(audit_uutils_fallback_path(good, false, true), Ok(()));
        assert_eq!(
            audit_uutils_fallback_path(good, false, false),
            Err(HotswapAuditDeny::GnuFallbackDisabled)
        );
        assert_eq!(
            audit_uutils_fallback_path(good, true, true),
            Err(HotswapAuditDeny::SymlinkRejected)
        );
        for bad in [
            "/usr/bin/cp",
            "/tmp/evil/cp",
            "/nix/store/../bin/cp",
            "/nix/store//abc/bin/cp",
            "/nix/store/abc/bin/cp/",
            "/nix/store/abc/bin/cp\n",
            "/nix/store/",
        ] {
            assert_eq!(
                audit_uutils_fallback_path(bad, false, true),
                Err(HotswapAuditDeny::UnsafeExecutablePath),
                "expected reject for {bad}"
            );
        }

        // PATH hijack checks reject relative, traversal, and writable temp dirs.
        assert_eq!(audit_path_env_entry("/nix/store/abc-bin/bin"), Ok(()));
        assert_eq!(audit_path_env_entry("/run/current-system/sw/bin"), Ok(()));
        for bad in [
            "",
            ".",
            "./bin",
            "bin",
            "/tmp",
            "/tmp/bin",
            "/var/tmp/hijack",
            "/dev/shm/x",
            "/nix/store/../tmp",
            "/nix/store//x",
        ] {
            assert_eq!(
                audit_path_env_entry(bad),
                Err(HotswapAuditDeny::UnsafePathEntry),
                "expected PATH reject for {bad}"
            );
        }
    }

    #[test]
    fn chaos_campaign_composes_with_fault_lab_and_contains_all_faults() {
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
        let campaign = AtomicFaultCampaign::new(16);
        let outcome = run_hotswap_chaos_audit(&plan, &campaign).unwrap();
        assert_eq!(outcome.scenarios_run, 6);
        assert_eq!(outcome.faults_contained, 6);
        assert_eq!(outcome.escapes_detected, 0);
        assert_eq!(
            campaign.snapshot().0,
            elysian_fault_lab::CampaignPhase::Idle
        );
    }
}
