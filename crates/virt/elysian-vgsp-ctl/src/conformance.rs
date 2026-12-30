//! Deterministic Mock-GSP multi-VM conformance runner.

use alloc::vec::Vec;

use crate::latch::AtomicVgspCtlLatch;
use crate::policy::{
    AttachRequest, GMMU_PTE_EXEC_DISABLE, GMMU_PTE_PRESENT, GMMU_PTE_WRITABLE, PCI_CLASS_DISPLAY,
    PCI_CLASS_STORAGE, PolicyError, RTX_4090_AUDIO_DEVICE_ID, RTX_4090_DEVICE_ID,
    RTX_4090_VENDOR_ID, RpcCommand, SAMSUNG_980_PRO_DEVICE_ID, SAMSUNG_990_PRO_DEVICE_ID,
    SAMSUNG_VENDOR_ID, validate_gmmu_pte_flags, validate_mediated_gpu_attach,
    validate_paired_rtx_audio, validate_rpc_command,
};
use crate::profile::{
    MdevUuid, ProfileError, SlicePlanner, VGSP_MAX_INSTANCES, VGSP_RTX4090_TOTAL_MIB, VgspProfile,
};

/// Result of a single deterministic Mock-GSP conformance scenario.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScenarioResult {
    /// Stable scenario identifier.
    pub name: &'static str,
    /// `true` iff every assertion in the scenario held.
    pub passed: bool,
}

/// Summary report returned by [`run_mock_gsp_conformance`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConformanceReport {
    /// Per-scenario outcomes.
    pub scenarios: Vec<ScenarioResult>,
    /// Number of passing scenarios.
    pub passed: usize,
    /// Total executed scenarios.
    pub total: usize,
    /// Basis-point pass rate (`0..=10000`).
    pub pass_bps: u32,
}

fn mk_uuid(n: u8) -> MdevUuid {
    let mut b = [0x42u8; 16];
    b[15] = n;
    MdevUuid::from_bytes(b).expect("non-zero uuid")
}

type ScenarioCheck = (&'static str, fn() -> bool);

/// Executes all 8 deterministic Mock-GSP multi-VM conformance scenarios.
#[must_use]
pub fn run_mock_gsp_conformance() -> ConformanceReport {
    let checks: [ScenarioCheck; 8] = [
        ("slice_4g_6x_packing_budget", s_slice_4g_packing),
        ("slice_8g_plus_12g_budget", s_slice_8g_12g),
        ("cross_tenant_handle_isolation", s_cross_tenant_isolation),
        ("default_deny_rpc_allowlist", s_rpc_allowlist),
        ("gmmu_pte_writable_without_present_rejected", s_gmmu_pte),
        ("non_display_class_and_storage_denied", s_storage_and_class),
        ("flr_required_and_fault_absorbing", s_flr_and_fault),
        ("rtx_4090_opt_in_and_restore_armed_gate", s_rtx_opt_in),
    ];

    let mut scenarios = Vec::with_capacity(checks.len());
    let mut passed = 0usize;
    for (name, f) in checks {
        let ok = f();
        if ok {
            passed += 1;
        }
        scenarios.push(ScenarioResult { name, passed: ok });
    }
    let total = checks.len();
    let pass_bps = if total == 0 {
        0
    } else {
        ((passed as u64) * 10_000 / (total as u64)) as u32
    };
    ConformanceReport {
        scenarios,
        passed,
        total,
        pass_bps,
    }
}

fn s_slice_4g_packing() -> bool {
    let Ok(mut p) = SlicePlanner::new(VGSP_RTX4090_TOTAL_MIB, 0) else {
        return false;
    };
    for i in 1..=(VGSP_MAX_INSTANCES as u8) {
        if p.create_slice(mk_uuid(i), i as u32, VgspProfile::Slice4G)
            .is_err()
        {
            return false;
        }
    }
    p.allocated_mib() == VGSP_RTX4090_TOTAL_MIB
        && p.create_slice(mk_uuid(7), 7, VgspProfile::Slice4G)
            == Err(ProfileError::CapacityExceeded)
}

fn s_slice_8g_12g() -> bool {
    let Ok(mut p) = SlicePlanner::new(VGSP_RTX4090_TOTAL_MIB, 0) else {
        return false;
    };
    p.create_slice(mk_uuid(1), 1, VgspProfile::Slice8G).is_ok()
        && p.create_slice(mk_uuid(2), 2, VgspProfile::Slice12G).is_ok()
        && p.create_slice(mk_uuid(3), 3, VgspProfile::Slice8G) == Err(ProfileError::BudgetExceeded)
}

fn s_cross_tenant_isolation() -> bool {
    let Ok(mut p) = SlicePlanner::new(VGSP_RTX4090_TOTAL_MIB, 0) else {
        return false;
    };
    let u1 = mk_uuid(1);
    p.create_slice(u1, 10, VgspProfile::Slice4G).is_ok()
        && p.lookup_for_tenant(u1, 20) == Err(ProfileError::CrossTenantDenied)
        && p.bind(u1, 20) == Err(ProfileError::CrossTenantDenied)
}

fn s_rpc_allowlist() -> bool {
    validate_rpc_command(RpcCommand::AllocChannel).is_ok()
        && validate_rpc_command(RpcCommand::MapVram).is_ok()
        && validate_rpc_command(RpcCommand::VbiosFlash) == Err(PolicyError::RpcCommandDenied)
        && validate_rpc_command(RpcCommand::I2cDdc) == Err(PolicyError::RpcCommandDenied)
        && validate_rpc_command(RpcCommand::PmuClockOverride) == Err(PolicyError::RpcCommandDenied)
        && validate_rpc_command(RpcCommand::EccFuse) == Err(PolicyError::RpcCommandDenied)
        && validate_rpc_command(RpcCommand::RawSysmemEscape) == Err(PolicyError::RpcCommandDenied)
        && validate_rpc_command(RpcCommand::Unknown(0x9999)) == Err(PolicyError::RpcCommandDenied)
}

fn s_gmmu_pte() -> bool {
    validate_gmmu_pte_flags(GMMU_PTE_WRITABLE) == Err(PolicyError::WritableWithoutPresent)
        && validate_gmmu_pte_flags(0x100) == Err(PolicyError::UnknownPteBits)
        && validate_gmmu_pte_flags(GMMU_PTE_PRESENT | GMMU_PTE_WRITABLE | GMMU_PTE_EXEC_DISABLE)
            .is_ok()
}

fn s_storage_and_class() -> bool {
    let base = AttachRequest {
        vendor: RTX_4090_VENDOR_ID,
        device: RTX_4090_DEVICE_ID,
        base_class: PCI_CLASS_DISPLAY,
        iommu_group: 12,
        pool_name: None,
        mount_path: None,
        opt_in_mediated: true,
        host_restore_armed: true,
    };
    let s980 = AttachRequest {
        vendor: SAMSUNG_VENDOR_ID,
        device: SAMSUNG_980_PRO_DEVICE_ID,
        ..base
    };
    let s990 = AttachRequest {
        vendor: SAMSUNG_VENDOR_ID,
        device: SAMSUNG_990_PRO_DEVICE_ID,
        ..base
    };
    let cls_storage = AttachRequest {
        base_class: PCI_CLASS_STORAGE,
        ..base
    };
    let cls_net = AttachRequest {
        base_class: 0x02,
        ..base
    };
    let rpool = AttachRequest {
        pool_name: Some("rpool/data"),
        ..base
    };
    let boot = AttachRequest {
        mount_path: Some("/boot/efi"),
        ..base
    };
    validate_mediated_gpu_attach(&s980) == Err(PolicyError::DeniedHostStorage)
        && validate_mediated_gpu_attach(&s990) == Err(PolicyError::DeniedHostStorage)
        && validate_mediated_gpu_attach(&cls_storage) == Err(PolicyError::DeniedHostStorage)
        && validate_mediated_gpu_attach(&cls_net) == Err(PolicyError::NotDisplayClass)
        && validate_mediated_gpu_attach(&rpool) == Err(PolicyError::ProtectedPool)
        && validate_mediated_gpu_attach(&boot) == Err(PolicyError::ProtectedBootMount)
}

fn s_flr_and_fault() -> bool {
    let Ok(mut p) = SlicePlanner::new(VGSP_RTX4090_TOTAL_MIB, 0) else {
        return false;
    };
    let u = mk_uuid(9);
    if p.create_slice(u, 1, VgspProfile::Slice4G).is_err() {
        return false;
    }
    if p.bind(u, 1).is_err() || p.activate(u, 1).is_err() {
        return false;
    }
    if p.destroy(u, 1) != Err(ProfileError::FlrRequired) {
        return false;
    }
    if p.begin_release(u, 1).is_err() || p.destroy(u, 1) != Err(ProfileError::FlrRequired) {
        return false;
    }
    if p.complete_flr(u, 1).is_err() || p.destroy(u, 1).is_err() {
        return false;
    }
    let latch = AtomicVgspCtlLatch::new();
    latch.arm_restore()
        && latch.try_acquire_slot()
        && !latch.mark_flr_done()
        && latch.release_slot()
        && latch.mark_flr_done()
        && !AtomicVgspCtlLatch::can_rebind_word(latch.trip_fault())
}

fn s_rtx_opt_in() -> bool {
    let base = AttachRequest {
        vendor: RTX_4090_VENDOR_ID,
        device: RTX_4090_DEVICE_ID,
        base_class: PCI_CLASS_DISPLAY,
        iommu_group: 12,
        pool_name: None,
        mount_path: None,
        opt_in_mediated: false,
        host_restore_armed: true,
    };
    let armed = AttachRequest {
        opt_in_mediated: true,
        host_restore_armed: true,
        ..base
    };
    let no_restore = AttachRequest {
        opt_in_mediated: true,
        host_restore_armed: false,
        ..base
    };
    validate_mediated_gpu_attach(&base) == Err(PolicyError::MediatedOptInRequired)
        && validate_mediated_gpu_attach(&no_restore) == Err(PolicyError::MediatedOptInRequired)
        && validate_mediated_gpu_attach(&armed).is_ok()
        && validate_paired_rtx_audio(
            RTX_4090_VENDOR_ID,
            RTX_4090_DEVICE_ID,
            RTX_4090_VENDOR_ID,
            RTX_4090_AUDIO_DEVICE_ID,
        )
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn mock_gsp_conformance_passes_all_8_scenarios() {
        let report = run_mock_gsp_conformance();
        assert_eq!(report.total, 8);
        assert_eq!(report.passed, 8);
        assert_eq!(report.pass_bps, 10_000);
        for s in &report.scenarios {
            assert!(s.passed, "scenario failed: {}", s.name);
        }
    }
}
