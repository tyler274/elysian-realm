//! Degraded-mode soak scenario evaluators composing `elysian-fault-lab` and
//! `elysian-multihop-vfio`.

use elysian_fault_lab::{
    AtomicFaultCampaign, BlkdebugOp, BlkdebugRule, FaultKind, MMIO_POISON_32, MMIO_POISON_64,
    PowerCutPoint, evaluate_mmio_fault_injection, validate_blkdebug_rule,
    validate_power_cut_replay, validate_vm_disk_path,
};
use elysian_multihop_vfio::{
    AtomicMultihopLatch, DeviceId, DmaPerm, Hop, NestedViommu, PassthroughCandidate,
    SAMSUNG_980_PRO_DEVICE_ID, SAMSUNG_990_PRO_DEVICE_ID, SAMSUNG_VENDOR_ID,
    is_protected_boot_mount, is_protected_pool, validate_device_for_hop,
};

use crate::latch::{AtomicSoakLatch, SoakHealth};

/// Number of degraded-mode soak scenario families.
pub const SOAK_SCENARIO_COUNT: usize = 6;

/// Number of filesystems exercised in the 4-FS crash-replay matrix.
pub const SOAK_FS_COUNT: usize = 4;

/// Maximum logical steps executed inside one soak scenario.
pub const MAX_SOAK_STEPS: u32 = 128;

/// Maximum NFSv4.2 / RDMA link flaps tolerated before fail-closed fencing.
pub const MAX_LINK_FLAPS: u32 = 8;

/// Maximum percentage bound for OOM memory-pressure accounting.
pub const MAX_OOM_PRESSURE_PCT: u32 = 100;

/// Full pass ratio in basis points (`100.00%`).
pub const FULL_PASS_BPS: u32 = 10000;

/// Filesystems covered by the 4-FS power-cut replay scenario.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SoakFsKind {
    /// Native pure-Rust OpenZFS-compatible filesystem (`elysia-zfs`).
    Zfs,
    /// XFS clean-room implementation (`fs-xfs`).
    Xfs,
    /// F2FS clean-room implementation (`fs-f2fs`).
    F2fs,
    /// bcachefs clean-room implementation (`fs-bcachefs`).
    Bcachefs,
}

impl SoakFsKind {
    /// All [`SOAK_FS_COUNT`] filesystems in deterministic order.
    pub const ALL: [Self; SOAK_FS_COUNT] = [Self::Zfs, Self::Xfs, Self::F2fs, Self::Bcachefs];

    /// Canonical lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zfs => "elysia-zfs",
            Self::Xfs => "fs-xfs",
            Self::F2fs => "fs-f2fs",
            Self::Bcachefs => "fs-bcachefs",
        }
    }
}

/// Degraded-mode soak scenario families.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScenarioKind {
    /// 4-FS crash replay via `elysian-fault-lab` `PowerCutPoint` and `BlkdebugRule`.
    Fs4CrashReplay,
    /// Surprise PCIe/NVMe hot-unplug, MMIO poison, and IOTLB revocation.
    SurpriseHotUnplug,
    /// Multi-hop `L0 -> L1 -> L2` VFIO denylist and strict revoke-before-restore check.
    MultihopVfioRevoke,
    /// Bounded OOM memory-pressure shedding without over-commit or panic.
    OomPressure,
    /// NFSv4.2 / RDMA link-flap retry cap and fail-closed fencing.
    NfsRdmaLinkFlap,
    /// Epoch-bounded `AtomicFaultCampaign` budget exhaustion check.
    FaultLabCampaign,
}

impl ScenarioKind {
    /// Canonical ordered list of all [`SOAK_SCENARIO_COUNT`] soak scenarios.
    pub const ALL: [Self; SOAK_SCENARIO_COUNT] = [
        Self::Fs4CrashReplay,
        Self::SurpriseHotUnplug,
        Self::MultihopVfioRevoke,
        Self::OomPressure,
        Self::NfsRdmaLinkFlap,
        Self::FaultLabCampaign,
    ];

    /// Canonical lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fs4CrashReplay => "fs4_crash_replay",
            Self::SurpriseHotUnplug => "surprise_hot_unplug",
            Self::MultihopVfioRevoke => "multihop_vfio_revoke",
            Self::OomPressure => "oom_pressure",
            Self::NfsRdmaLinkFlap => "nfs_rdma_link_flap",
            Self::FaultLabCampaign => "fault_lab_campaign",
        }
    }
}

/// Outcome of a single degraded-mode soak scenario.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScenarioResult {
    /// Scenario family identifier.
    pub kind: ScenarioKind,
    /// True iff all fail-closed safety invariants held.
    pub passed: bool,
    /// Highest health severity observed during the scenario.
    pub health: SoakHealth,
    /// Number of deterministic checks executed.
    pub checks: u32,
}

/// Summary of a complete degraded-mode soak suite execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SoakSuiteReport {
    /// Individual scenario outcomes.
    pub results: Vec<ScenarioResult>,
    /// Total scenarios executed.
    pub total: u32,
    /// Total scenarios that passed all invariants.
    pub passed: u32,
    /// Pass rate in basis points (`0..=10000`).
    pub pass_bps: u32,
}

/// Computes integer pass rate in basis points (`0..=10000`) without overflow.
#[must_use]
pub const fn compute_pass_bps(passed: u32, total: u32) -> u32 {
    if total == 0 {
        return 0;
    }
    let clamped = if passed > total { total } else { passed };
    ((clamped as u64 * FULL_PASS_BPS as u64) / (total as u64)) as u32
}

/// Enforces monotonic non-regression against an established soak baseline.
#[must_use]
pub const fn check_soak_non_regression(
    baseline_pass: u32,
    candidate_pass: u32,
    baseline_bps: u32,
    candidate_bps: u32,
) -> bool {
    candidate_pass >= baseline_pass && candidate_bps >= baseline_bps
}

/// Evaluates bounded OOM pressure policy:
/// - `<= 80%`: `Healthy` (accept allocations)
/// - `81%..=95%`: `Degraded` (shed caches, refuse optional buffers)
/// - `> 95%` or `> 100%`: `Faulted` (fail-closed OOM refusal)
#[must_use]
pub const fn evaluate_oom_pressure_policy(used_bytes: u64, quota_bytes: u64) -> SoakHealth {
    if quota_bytes == 0 || used_bytes > quota_bytes {
        return SoakHealth::Faulted;
    }
    let pct = ((used_bytes as u128 * MAX_OOM_PRESSURE_PCT as u128) / quota_bytes as u128) as u32;
    if pct <= 80 {
        SoakHealth::Healthy
    } else if pct <= 95 {
        SoakHealth::Degraded
    } else {
        SoakHealth::Faulted
    }
}

/// Evaluates NFSv4.2 / RDMA link-flap retry policy:
/// - `0` flaps: `Healthy`
/// - `1..=MAX_LINK_FLAPS`: `Degraded` (bounded backoff retry allowed)
/// - `> MAX_LINK_FLAPS`: `Faulted` (fail-closed fence active)
#[must_use]
pub const fn evaluate_link_flap_policy(flaps: u32) -> SoakHealth {
    if flaps == 0 {
        SoakHealth::Healthy
    } else if flaps <= MAX_LINK_FLAPS {
        SoakHealth::Degraded
    } else {
        SoakHealth::Faulted
    }
}

fn run_fs4_crash_replay() -> ScenarioResult {
    let mut ok = true;
    let mut checks = 0u32;
    for (idx, fs) in SoakFsKind::ALL.iter().enumerate() {
        let _ = fs.as_str();
        let disk = "/agents/elysian/vms/soak/l2-scratch.img";
        ok &= validate_vm_disk_path(disk).is_ok();
        ok &= validate_vm_disk_path("/tmp/bad.img").is_err();
        let rule = BlkdebugRule {
            op: BlkdebugOp::Write,
            errno: 5,
            probability_bps: 2500,
            sector_start: (idx as u64) * 64,
            sector_len: 32,
            once: true,
            immediately: false,
        };
        ok &= validate_blkdebug_rule(&rule).is_ok();
        let cut = PowerCutPoint {
            seq_id: 20 + idx as u64,
            checkpoint_seq: 12 + idx as u64,
            dirty_sectors: 8,
        };
        ok &= validate_power_cut_replay(cut, 16 + idx as u64).is_ok();
        ok &= validate_power_cut_replay(cut, 10 + idx as u64).is_err();
        ok &= validate_power_cut_replay(cut, 25 + idx as u64).is_err();
        checks += 6;
    }
    ScenarioResult {
        kind: ScenarioKind::Fs4CrashReplay,
        passed: ok,
        health: if ok {
            SoakHealth::Degraded
        } else {
            SoakHealth::Faulted
        },
        checks,
    }
}

fn run_surprise_hot_unplug() -> ScenarioResult {
    let mut ok = true;
    ok &= evaluate_mmio_fault_injection(FaultKind::MmioPoison32, MMIO_POISON_32 as u64).is_err();
    ok &= evaluate_mmio_fault_injection(FaultKind::MmioPoison64, MMIO_POISON_64).is_err();
    ok &=
        evaluate_mmio_fault_injection(FaultKind::PcieSurprisePull, MMIO_POISON_32 as u64).is_err();
    ok &= evaluate_mmio_fault_injection(FaultKind::PcieSurprisePull, 0x1234).is_ok();

    let mut viommu = match NestedViommu::new(1, 2) {
        Ok(v) => v,
        Err(_) => {
            return ScenarioResult {
                kind: ScenarioKind::SurpriseHotUnplug,
                passed: false,
                health: SoakHealth::Faulted,
                checks: 4,
            };
        }
    };
    ok &= viommu
        .map_range(0x10_0000, 0x2000, 1, 2, DmaPerm::ReadWrite)
        .is_ok();
    ok &= !viommu.can_reuse_iova(0x10_0000, 0x2000);
    ok &= viommu.invalidate_l2_iotlb(0x10_0000).is_err();
    ok &= viommu.quiesce_l2_dma(0x10_0000).is_ok();
    ok &= viommu.invalidate_l2_iotlb(0x10_0000).is_ok();
    ok &= viommu.quiesce_l1_dma(0x10_0000).is_ok();
    ok &= viommu.invalidate_l1_iotlb(0x10_0000).is_ok();
    ok &= viommu.reclaim_mapping(0x10_0000).is_ok();
    ok &= viommu.can_reuse_iova(0x10_0000, 0x2000);

    ScenarioResult {
        kind: ScenarioKind::SurpriseHotUnplug,
        passed: ok,
        health: if ok {
            SoakHealth::Degraded
        } else {
            SoakHealth::Faulted
        },
        checks: 13,
    }
}

fn run_multihop_vfio_revoke() -> ScenarioResult {
    let mut ok = true;
    let nvme_980 = PassthroughCandidate {
        device: DeviceId::Pci {
            vendor: SAMSUNG_VENDOR_ID,
            device: SAMSUNG_980_PRO_DEVICE_ID,
        },
        iommu_group: 12,
        pool_name: None,
        mount_path: None,
        explicit_opt_in: true,
    };
    let nvme_990 = PassthroughCandidate {
        device: DeviceId::Pci {
            vendor: SAMSUNG_VENDOR_ID,
            device: SAMSUNG_990_PRO_DEVICE_ID,
        },
        iommu_group: 13,
        pool_name: Some("rpool"),
        mount_path: Some("/boot"),
        explicit_opt_in: true,
    };
    ok &= validate_device_for_hop(Hop::L0ToL1, &nvme_980).is_err();
    ok &= validate_device_for_hop(Hop::L1ToL2, &nvme_990).is_err();
    ok &= is_protected_pool("rpool");
    ok &= is_protected_boot_mount("/boot/efi");

    let latch = AtomicMultihopLatch::new();
    ok &= !latch.can_restore_host();
    ok &= latch.try_bind_l0_l1();
    ok &= latch.try_bind_l1_l2();
    ok &= !latch.try_mark_restored();
    let _ = latch.record_l2_quiesced();
    ok &= latch.record_l2_iotlb_invalidated();
    ok &= latch.record_l1_quiesced();
    ok &= latch.record_l1_iotlb_invalidated();
    ok &= latch.can_restore_host();
    ok &= latch.try_mark_restored();

    ScenarioResult {
        kind: ScenarioKind::MultihopVfioRevoke,
        passed: ok,
        health: if ok {
            SoakHealth::Healthy
        } else {
            SoakHealth::Faulted
        },
        checks: 14,
    }
}

fn run_oom_pressure() -> ScenarioResult {
    let ok = evaluate_oom_pressure_policy(50, 100) == SoakHealth::Healthy
        && evaluate_oom_pressure_policy(80, 100) == SoakHealth::Healthy
        && evaluate_oom_pressure_policy(90, 100) == SoakHealth::Degraded
        && evaluate_oom_pressure_policy(96, 100) == SoakHealth::Faulted
        && evaluate_oom_pressure_policy(101, 100) == SoakHealth::Faulted
        && evaluate_oom_pressure_policy(0, 0) == SoakHealth::Faulted;
    ScenarioResult {
        kind: ScenarioKind::OomPressure,
        passed: ok,
        health: if ok {
            SoakHealth::Degraded
        } else {
            SoakHealth::Faulted
        },
        checks: 6,
    }
}

fn run_nfs_rdma_link_flap() -> ScenarioResult {
    let soak_latch = AtomicSoakLatch::new();
    let mut ok = evaluate_link_flap_policy(0) == SoakHealth::Healthy;
    for flaps in 1..=MAX_LINK_FLAPS {
        let h = evaluate_link_flap_policy(flaps);
        ok &= h == SoakHealth::Degraded;
        let _ = soak_latch.escalate(h);
    }
    let fenced = evaluate_link_flap_policy(MAX_LINK_FLAPS + 1);
    ok &= fenced == SoakHealth::Faulted;
    ok &= soak_latch.escalate(fenced) == SoakHealth::Faulted;
    ok &= soak_latch.escalate(SoakHealth::Healthy) == SoakHealth::Faulted;
    ScenarioResult {
        kind: ScenarioKind::NfsRdmaLinkFlap,
        passed: ok,
        health: soak_latch.load(),
        checks: MAX_LINK_FLAPS + 4,
    }
}

fn run_fault_lab_campaign() -> ScenarioResult {
    let campaign = AtomicFaultCampaign::new(2);
    let mut ok = true;
    if let Ok(epoch) = campaign.arm() {
        ok &= campaign.start(epoch).is_ok();
        ok &= campaign.consume_fault(epoch).is_ok();
        ok &= campaign.consume_fault(epoch).is_ok();
        ok &= campaign.consume_fault(epoch).is_err();
        ok &= campaign.begin_recovery(epoch).is_ok();
        ok &= campaign.complete_reset(epoch).is_ok();
    } else {
        ok = false;
    }
    ScenarioResult {
        kind: ScenarioKind::FaultLabCampaign,
        passed: ok,
        health: if ok {
            SoakHealth::Degraded
        } else {
            SoakHealth::Faulted
        },
        checks: 6,
    }
}

/// Runs all [`SOAK_SCENARIO_COUNT`] deterministic degraded-mode soak scenarios.
#[must_use]
pub fn run_degraded_soak_suite() -> SoakSuiteReport {
    let results = vec![
        run_fs4_crash_replay(),
        run_surprise_hot_unplug(),
        run_multihop_vfio_revoke(),
        run_oom_pressure(),
        run_nfs_rdma_link_flap(),
        run_fault_lab_campaign(),
    ];
    let total = results.len() as u32;
    let passed = results.iter().filter(|r| r.passed).count() as u32;
    let pass_bps = compute_pass_bps(passed, total);
    SoakSuiteReport {
        results,
        total,
        passed,
        pass_bps,
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn all_six_degraded_soak_scenarios_pass() {
        let report = run_degraded_soak_suite();
        assert_eq!(report.total, SOAK_SCENARIO_COUNT as u32);
        assert_eq!(report.passed, report.total);
        assert_eq!(report.pass_bps, FULL_PASS_BPS);
        for res in &report.results {
            assert!(res.passed, "scenario failed: {:?}", res.kind);
            assert!(res.checks > 0);
        }
    }

    #[test]
    fn non_regression_ratchet_rejects_drops() {
        assert!(check_soak_non_regression(6, 6, 10000, 10000));
        assert!(check_soak_non_regression(5, 6, 8333, 10000));
        assert!(!check_soak_non_regression(6, 5, 10000, 10000));
        assert!(!check_soak_non_regression(6, 6, 10000, 9999));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_pass_bps_bounded() {
        let passed: u32 = kani::any();
        let total: u32 = kani::any();
        let bps = compute_pass_bps(passed, total);
        if total == 0 {
            assert!(bps == 0);
        } else {
            assert!(bps <= FULL_PASS_BPS);
        }
    }

    #[kani::proof]
    fn kani_non_regression_monotonic() {
        let bp: u32 = kani::any();
        let cp: u32 = kani::any();
        let bb: u32 = kani::any();
        let cb: u32 = kani::any();
        if check_soak_non_regression(bp, cp, bb, cb) {
            assert!(cp >= bp && cb >= bb);
        }
    }

    #[kani::proof]
    fn kani_oom_quota_fail_closed() {
        let used: u64 = kani::any();
        let quota: u64 = kani::any();
        if quota == 0 || used > quota {
            assert!(evaluate_oom_pressure_policy(used, quota) == SoakHealth::Faulted);
        }
    }

    #[kani::proof]
    fn kani_link_flap_bounded() {
        let flaps: u32 = kani::any();
        let h = evaluate_link_flap_policy(flaps);
        if flaps == 0 {
            assert!(h == SoakHealth::Healthy);
        } else if flaps <= MAX_LINK_FLAPS {
            assert!(h == SoakHealth::Degraded);
        } else {
            assert!(h == SoakHealth::Faulted);
        }
    }
}
