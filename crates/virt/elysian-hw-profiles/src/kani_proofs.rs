//! Assumption-free bounded proofs for `elysian-hw-profiles` (`DAB-718`).

use super::*;

#[kani::proof]
fn hw_profile_power_envelope_soundness() {
    let idle_w: u16 = kani::any();
    let balanced_w: u16 = kani::any();
    let perf_w: u16 = kani::any();
    let tj_max_c: u8 = kani::any();
    let env = PowerEnvelope {
        idle_w,
        balanced_w,
        perf_w,
        tj_max_c,
    };
    if is_valid_power_envelope(env) {
        assert!(idle_w > 0);
        assert!(idle_w < balanced_w);
        assert!(balanced_w <= perf_w);
        assert!(tj_max_c >= MIN_TJ_MAX_C && tj_max_c <= MAX_TJ_MAX_C);
    }
}

#[kani::proof]
fn hw_profile_firmware_legacy_bios_rejected() {
    let raw: u8 = kani::any();
    let fw = match raw % 4 {
        0 => FirmwareKind::LegacyBios,
        1 => FirmwareKind::UefiAcpi,
        2 => FirmwareKind::UefiDeviceTree,
        _ => FirmwareKind::UefiAcpiOrDeviceTree,
    };
    assert!(!firmware_compatible(FirmwareKind::LegacyBios, fw));
    assert!(!firmware_compatible(fw, FirmwareKind::LegacyBios));
}

#[kani::proof]
fn hw_profile_cluster_sum_and_dma_checked() {
    let c0: u8 = kani::any();
    let t0: u8 = if kani::any() { 1 } else { 2 };
    let dma_dev: u8 = kani::any();
    let dma_plat: u8 = kani::any();
    let declared: u16 = kani::any();

    let clusters = [CpuCluster {
        id: 0,
        class: ClusterClass::Performance,
        cores: c0,
        threads_per_core: t0,
    }];
    let devices = [DeviceSpec {
        role: DeviceRole::Gpu,
        bus: BusKind::Pcie,
        vendor_id: 0x10de,
        product_id: 0x2b85,
        dma_bits: dma_dev,
        silicon_verified: false,
    }];
    let profile = HardwareProfile {
        id: "sym",
        name: "Symbolic",
        arch: Arch::X86_64,
        firmware: FirmwareKind::UefiAcpi,
        total_logical_cpus: declared,
        supports_usb4_tb4: false,
        requires_iommu: true,
        platform_dma_bits: dma_plat,
        power: PowerEnvelope {
            idle_w: 10,
            balanced_w: 50,
            perf_w: 100,
            tj_max_c: 95,
        },
        clusters: &clusters,
        devices: &devices,
    };

    if validate_profile(&profile).is_ok() {
        assert!(c0 > 0);
        assert!(declared == (c0 as u16) * (t0 as u16));
        assert!(declared <= MAX_LOGICAL_CORES);
        assert!(dma_plat >= MIN_DMA_BITS && dma_plat <= MAX_DMA_BITS);
        assert!(dma_dev >= MIN_DMA_BITS && dma_dev <= dma_plat);
    }
}

#[kani::proof]
fn hw_profile_canonical_matrix_verified() {
    let profiles = canonical_profiles();
    assert!(validate_profile(&profiles[0]).is_ok());
    assert!(validate_profile(&profiles[1]).is_ok());
    assert!(validate_profile(&profiles[2]).is_ok());
    let cmp = compare_profiles(&profiles[0], &profiles[2]);
    assert!(cmp.both_valid);
    assert!(!cmp.same_arch);
    assert!(cmp.firmware_compatible);
}

#[kani::proof]
fn sandbox_profile_gpu_and_socket_isolation() {
    use crate::sandbox_profiles::{
        CANONICAL_SANDBOX_PROFILES, GpuAccessMode, HostSocketPolicy, SandboxCacheLayout,
        SandboxProfile, SandboxProfileError, resolve_gpu_mode, validate_sandbox_policy,
    };

    let allow_x11: bool = kani::any();
    let allow_wayland: bool = kani::any();
    let allow_primary: bool = kani::any();
    let allow_nix_daemon: bool = kani::any();
    let opt_in: bool = kani::any();
    let mode_raw: u8 = kani::any();
    let gpu_mode = match mode_raw % 4 {
        0 => GpuAccessMode::HeadlessLavapipe,
        1 => GpuAccessMode::RenderNodeOptIn,
        2 => GpuAccessMode::VulkanVenusOptIn,
        _ => GpuAccessMode::PrimaryCardExplicit,
    };
    let vcpus: u16 = kani::any();
    let memory_mib: u32 = kani::any();
    let sockets = HostSocketPolicy {
        allow_x11_socket: allow_x11,
        allow_wayland_socket: allow_wayland,
        allow_primary_card: allow_primary,
        allow_nix_daemon,
    };

    let profile = SandboxProfile {
        id: "sym-profile",
        description: "symbolic",
        repo: "tyler274/elysian-realm",
        gpu_mode,
        sockets,
        vcpus,
        memory_mib,
        caches: SandboxCacheLayout::canonical(),
        components: &["comp"],
        dx_budget: CANONICAL_SANDBOX_PROFILES[0].dx_budget,
        supports_render_node_opt_in: opt_in,
    };

    if validate_sandbox_policy(sockets, gpu_mode, opt_in, vcpus, memory_mib).is_ok() {
        assert!(!allow_x11 && !allow_wayland && !allow_nix_daemon);
        assert!(vcpus >= 1 && vcpus <= 64);
        assert!(memory_mib >= 256 && memory_mib <= 131_072);
        if matches!(gpu_mode, GpuAccessMode::PrimaryCardExplicit) {
            assert!(allow_primary);
        }
        if matches!(
            gpu_mode,
            GpuAccessMode::RenderNodeOptIn | GpuAccessMode::VulkanVenusOptIn
        ) {
            assert!(opt_in);
        }
    }

    if !allow_primary {
        assert_eq!(
            resolve_gpu_mode(&profile, GpuAccessMode::PrimaryCardExplicit),
            Err(SandboxProfileError::PrimaryCardDenied)
        );
    }
    assert_eq!(
        resolve_gpu_mode(&profile, GpuAccessMode::HeadlessLavapipe),
        Ok(GpuAccessMode::HeadlessLavapipe)
    );
}

#[kani::proof]
fn sandbox_dx_budget_strict_comparison() {
    use crate::sandbox_profiles::{
        BudgetStatus, DxLatencyBudget, ROLLBACK_TARGET_MS, SPAWN_TARGET_MS, evaluate_dx_budget,
    };
    let spawn_ms: u32 = kani::any();
    let rollback_ms: u32 = kani::any();
    let report = evaluate_dx_budget(DxLatencyBudget {
        spawn_target_ms: SPAWN_TARGET_MS,
        rollback_target_ms: ROLLBACK_TARGET_MS,
        measured_spawn_ms: Some(spawn_ms),
        measured_rollback_ms: Some(rollback_ms),
    });
    assert_eq!(
        report.spawn == BudgetStatus::Pass,
        spawn_ms < SPAWN_TARGET_MS
    );
    assert_eq!(
        report.rollback == BudgetStatus::Pass,
        rollback_ms < ROLLBACK_TARGET_MS
    );
}
