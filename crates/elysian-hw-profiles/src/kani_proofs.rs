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
