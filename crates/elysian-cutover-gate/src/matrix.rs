//! Three-device stub/simulation pre-cutover matrix (`DAB-1480`, `M28.6`).
//!
//! Runs deterministic pure-safe checks for Cyrene (`x86_64`, AMD SVM), Laptop
//! (`x86_64`, Intel VMX), and ARM64 Tablet (`aarch64`, ARM64 NV2), composing
//! [`elysian_nested_virt_oracle`] and strictly separating
//! `passed_real_hw_passthrough`, `passed_emulated_stub`, and
//! `remaining_bare_metal_only`.

use crate::policy::{
    BusTransport, DENY_SAMSUNG_980_PRO_DEVICE, DENY_SAMSUNG_980_PRO_VENDOR,
    DENY_SAMSUNG_990_PRO_DEVICE, DENY_SAMSUNG_990_PRO_VENDOR, DeviceClass, OPTIN_HID_KBD_DEVICE,
    OPTIN_HID_KBD_VENDOR, OPTIN_HID_MOUSE_DEVICE, OPTIN_HID_MOUSE_VENDOR, OPTIN_RTL9210_DEVICE,
    OPTIN_RTL9210_VENDOR, OPTIN_RTX4090_AUDIO_DEVICE, OPTIN_RTX4090_AUDIO_VENDOR,
    OPTIN_RTX4090_DEVICE, OPTIN_RTX4090_VENDOR, OPTIN_SCARLETT_DEVICE, OPTIN_SCARLETT_VENDOR,
    OPTIN_UPS_DEVICE, OPTIN_UPS_VENDOR, OPTIN_USB_AUDIO_ALT_DEVICE, OPTIN_USB_AUDIO_ALT_VENDOR,
    OPTIN_WEBCAM_DEVICE, OPTIN_WEBCAM_VENDOR, OPTIN_WIFI_BT_DEVICE, OPTIN_WIFI_BT_VENDOR,
    PassthroughCandidate, PciBdf, PciId, StorageBackingRole, evaluate_gpu_vfio_pair,
    evaluate_passthrough_candidate,
};
use elysian_nested_virt_oracle::{
    HypervisorBackend, MMIO_POISON_32, NestedCaps, PhysRange, check_l1_l2_dma_isolation,
    check_nested_mmio_read_u32, negotiate_l2_caps,
};

/// Number of deterministic stub checks executed per target device profile.
pub const STUB_CHECK_COUNT: usize = 8;

/// Target reference machine in the 3-device pre-cutover matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceTarget {
    /// Cyrene desktop (`x86_64`, AMD Zen 5 `9950X3D`, AMD SVM).
    CyreneX86_64,
    /// Reference x86_64 laptop (ThinkPad P16 Gen 2, Intel VMX).
    LaptopX86_64,
    /// Reference ARM64 tablet (Surface Pro 11 `X1E80100`, ARM64 NV2).
    TabletAarch64,
}

/// CPU architecture of a matrix target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetArch {
    /// 64-bit x86 (`amd64`).
    X86_64,
    /// 64-bit ARM (`arm64`).
    Aarch64,
}

/// UEFI firmware handoff mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirmwareMode {
    /// UEFI with ACPI tables.
    UefiAcpi,
    /// UEFI providing ACPI or Device Tree handoff.
    UefiAcpiOrDeviceTree,
}

/// Honest verification evidence bucket for a readiness item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationTier {
    /// Verified on real physical hardware passthrough.
    PassedRealHwPassthrough,
    /// Verified in pure-safe host/stub/simulation execution.
    PassedEmulatedStub,
    /// Still requires physical bare-metal silicon execution.
    RemainingBareMetalOnly,
}

/// Identifier of an individual stub simulation check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StubCheckKind {
    /// Verifies `144d:a80a`, `144d:a80c`, and protected backing roles fail closed.
    HostStorageDenylist,
    /// Verifies explicit opt-in allowlist admission and default-deny rejection.
    OptInAllowlist,
    /// Verifies PCIe IOMMU group assignment and contamination denial.
    IommuGroupIsolation,
    /// Verifies RTX 4090 paired VFIO restore-trap gating (or N/A stub on non-dGPU targets).
    GpuVfioRestoreTrap,
    /// Verifies `L0 -> L1 -> L2` nested virtualization cap negotiation via `elysian-nested-virt-oracle`.
    NestedVirtCaps,
    /// Verifies nested MMIO `0xFFFF_FFFF` poison rejection via `elysian-nested-virt-oracle`.
    NestedMmioPoisonGuard,
    /// Verifies `L0`/`L1`/`L2` physical DMA disjointness via `elysian-nested-virt-oracle`.
    NestedDmaIsolation,
    /// Verifies DMA addressing width fits within the target platform width.
    PlatformDmaBounds,
}

/// Outcome of a single stub simulation check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StubCheckResult {
    /// Check identifier.
    pub kind: StubCheckKind,
    /// True iff the stub check satisfied its invariant.
    pub passed: bool,
    /// Classification bucket (stub runner never fabricates real-hardware passes).
    pub tier: VerificationTier,
}

/// Static descriptor for one target in the 3-device stub matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceMatrixProfile {
    /// Device target identifier.
    pub target: DeviceTarget,
    /// Stable string slug matching `tests/cutover-readiness-*.json`.
    pub device_id: &'static str,
    /// CPU architecture.
    pub arch: TargetArch,
    /// Firmware handoff mode.
    pub firmware: FirmwareMode,
    /// Hypervisor nesting backend passed to `elysian-nested-virt-oracle`.
    pub backend: HypervisorBackend,
    /// Platform logical CPU count.
    pub logical_cpus: u16,
    /// Platform DMA addressing width in bits.
    pub platform_dma_bits: u8,
    /// Device DMA width exercised in the stub check.
    pub sample_device_dma_bits: u8,
    /// Whether this target carries an opt-in Cyrene RTX 4090 VFIO pair.
    pub has_cyrene_rtx4090_pair: bool,
}

/// Aggregated report produced by running a device's stub matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceMatrixReport {
    /// Target device identifier.
    pub target: DeviceTarget,
    /// Individual stub check outcomes.
    pub checks: [StubCheckResult; STUB_CHECK_COUNT],
    /// Count of checks that passed in stub/emulated execution.
    pub passed_emulated_stub: u32,
    /// Count of checks that failed.
    pub failed_stub: u32,
}

/// Canonical Cyrene desktop matrix profile (`x86_64`, AMD SVM).
pub const CYRENE_X86_64_MATRIX: DeviceMatrixProfile = DeviceMatrixProfile {
    target: DeviceTarget::CyreneX86_64,
    device_id: "cyrene-x86_64",
    arch: TargetArch::X86_64,
    firmware: FirmwareMode::UefiAcpi,
    backend: HypervisorBackend::AmdSvm,
    logical_cpus: 32,
    platform_dma_bits: 48,
    sample_device_dma_bits: 48,
    has_cyrene_rtx4090_pair: true,
};

/// Canonical reference Laptop matrix profile (`x86_64`, Intel VMX).
pub const LAPTOP_X86_64_MATRIX: DeviceMatrixProfile = DeviceMatrixProfile {
    target: DeviceTarget::LaptopX86_64,
    device_id: "laptop-x86_64",
    arch: TargetArch::X86_64,
    firmware: FirmwareMode::UefiAcpi,
    backend: HypervisorBackend::IntelVmx,
    logical_cpus: 34,
    platform_dma_bits: 46,
    sample_device_dma_bits: 46,
    has_cyrene_rtx4090_pair: false,
};

/// Canonical reference ARM64 Tablet matrix profile (`aarch64`, ARM64 NV2).
pub const TABLET_AARCH64_MATRIX: DeviceMatrixProfile = DeviceMatrixProfile {
    target: DeviceTarget::TabletAarch64,
    device_id: "tablet-aarch64",
    arch: TargetArch::Aarch64,
    firmware: FirmwareMode::UefiAcpiOrDeviceTree,
    backend: HypervisorBackend::Arm64Nv2,
    logical_cpus: 12,
    platform_dma_bits: 40,
    sample_device_dma_bits: 40,
    has_cyrene_rtx4090_pair: false,
};

/// Returns all three canonical target matrix profiles.
#[must_use]
pub const fn canonical_matrix_profiles() -> [DeviceMatrixProfile; 3] {
    [
        CYRENE_X86_64_MATRIX,
        LAPTOP_X86_64_MATRIX,
        TABLET_AARCH64_MATRIX,
    ]
}

fn check_host_storage_denylist_stub() -> bool {
    let protected_bdf = match PciBdf::new(0, 0x02, 0x00, 0) {
        Ok(b) => b,
        Err(_) => return false,
    };
    let s980 = PassthroughCandidate {
        id: PciId::new(DENY_SAMSUNG_980_PRO_VENDOR, DENY_SAMSUNG_980_PRO_DEVICE),
        bdf: Some(protected_bdf),
        bus: BusTransport::Pcie,
        class: DeviceClass::HostStorage,
        backing: StorageBackingRole::Rpool,
        iommu_group: Some(1),
        group_members_denied: false,
        opt_in_enabled: true,
        usb_is_block_device: false,
        has_restore_trap: false,
        mmio_probe_u32: None,
        l0_host_range: None,
        l1_range: None,
        l2_range: None,
        l2_dma_mapping: None,
    };
    let s990 = PassthroughCandidate {
        id: PciId::new(DENY_SAMSUNG_990_PRO_VENDOR, DENY_SAMSUNG_990_PRO_DEVICE),
        backing: StorageBackingRole::Agents,
        ..s980
    };
    let usb_boot = PassthroughCandidate {
        id: PciId::new(OPTIN_RTL9210_VENDOR, OPTIN_RTL9210_DEVICE),
        bdf: None,
        bus: BusTransport::Usb,
        class: DeviceClass::UsbStorageBridge,
        backing: StorageBackingRole::Boot,
        iommu_group: None,
        group_members_denied: false,
        opt_in_enabled: true,
        usb_is_block_device: true,
        has_restore_trap: false,
        mmio_probe_u32: None,
        l0_host_range: None,
        l1_range: None,
        l2_range: None,
        l2_dma_mapping: None,
    };
    evaluate_passthrough_candidate(&s980, &[protected_bdf]).is_err()
        && evaluate_passthrough_candidate(&s990, &[protected_bdf]).is_err()
        && evaluate_passthrough_candidate(&usb_boot, &[protected_bdf]).is_err()
}

fn check_opt_in_allowlist_stub() -> bool {
    let allowlisted = [
        (
            OPTIN_RTL9210_VENDOR,
            OPTIN_RTL9210_DEVICE,
            DeviceClass::UsbStorageBridge,
        ),
        (
            OPTIN_SCARLETT_VENDOR,
            OPTIN_SCARLETT_DEVICE,
            DeviceClass::UsbAudio,
        ),
        (
            OPTIN_USB_AUDIO_ALT_VENDOR,
            OPTIN_USB_AUDIO_ALT_DEVICE,
            DeviceClass::UsbAudio,
        ),
        (
            OPTIN_WEBCAM_VENDOR,
            OPTIN_WEBCAM_DEVICE,
            DeviceClass::Webcam,
        ),
        (OPTIN_UPS_VENDOR, OPTIN_UPS_DEVICE, DeviceClass::Ups),
        (
            OPTIN_WIFI_BT_VENDOR,
            OPTIN_WIFI_BT_DEVICE,
            DeviceClass::WifiBt,
        ),
        (
            OPTIN_HID_MOUSE_VENDOR,
            OPTIN_HID_MOUSE_DEVICE,
            DeviceClass::Hid,
        ),
        (OPTIN_HID_KBD_VENDOR, OPTIN_HID_KBD_DEVICE, DeviceClass::Hid),
    ];
    let mut i = 0;
    while i < allowlisted.len() {
        let (v, d, class) = allowlisted[i];
        let cand = PassthroughCandidate {
            id: PciId::new(v, d),
            bdf: None,
            bus: BusTransport::Usb,
            class,
            backing: StorageBackingRole::None,
            iommu_group: None,
            group_members_denied: false,
            opt_in_enabled: true,
            usb_is_block_device: class == DeviceClass::UsbStorageBridge,
            has_restore_trap: false,
            mmio_probe_u32: None,
            l0_host_range: None,
            l1_range: None,
            l2_range: None,
            l2_dma_mapping: None,
        };
        if evaluate_passthrough_candidate(&cand, &[]).is_err() {
            return false;
        }
        let mut denied = cand;
        denied.opt_in_enabled = false;
        if evaluate_passthrough_candidate(&denied, &[]).is_ok() {
            return false;
        }
        i += 1;
    }
    true
}

fn check_iommu_isolation_stub() -> bool {
    let bdf = match PciBdf::new(0, 0x05, 0x00, 0) {
        Ok(b) => b,
        Err(_) => return false,
    };
    let mut cand = PassthroughCandidate {
        id: PciId::new(OPTIN_SCARLETT_VENDOR, OPTIN_SCARLETT_DEVICE),
        bdf: Some(bdf),
        bus: BusTransport::Pcie,
        class: DeviceClass::UsbAudio,
        backing: StorageBackingRole::None,
        iommu_group: None,
        group_members_denied: false,
        opt_in_enabled: true,
        usb_is_block_device: false,
        has_restore_trap: false,
        mmio_probe_u32: None,
        l0_host_range: None,
        l1_range: None,
        l2_range: None,
        l2_dma_mapping: None,
    };
    let missing_rejected = evaluate_passthrough_candidate(&cand, &[]).is_err();
    cand.iommu_group = Some(9);
    cand.group_members_denied = true;
    let contaminated_rejected = evaluate_passthrough_candidate(&cand, &[]).is_err();
    cand.group_members_denied = false;
    let clean_accepted = evaluate_passthrough_candidate(&cand, &[]).is_ok();
    missing_rejected && contaminated_rejected && clean_accepted
}

fn check_gpu_restore_trap_stub(has_pair: bool) -> bool {
    if !has_pair {
        return true;
    }
    let (gpu_bdf, aud_bdf) = match (PciBdf::new(0, 0x01, 0x00, 0), PciBdf::new(0, 0x01, 0x00, 1)) {
        (Ok(g), Ok(a)) => (g, a),
        _ => return false,
    };
    let mut gpu = PassthroughCandidate {
        id: PciId::new(OPTIN_RTX4090_VENDOR, OPTIN_RTX4090_DEVICE),
        bdf: Some(gpu_bdf),
        bus: BusTransport::Pcie,
        class: DeviceClass::DiscreteGpu,
        backing: StorageBackingRole::None,
        iommu_group: Some(15),
        group_members_denied: false,
        opt_in_enabled: true,
        usb_is_block_device: false,
        has_restore_trap: false,
        mmio_probe_u32: None,
        l0_host_range: None,
        l1_range: None,
        l2_range: None,
        l2_dma_mapping: None,
    };
    let mut aud = gpu;
    aud.id = PciId::new(OPTIN_RTX4090_AUDIO_VENDOR, OPTIN_RTX4090_AUDIO_DEVICE);
    aud.bdf = Some(aud_bdf);
    aud.class = DeviceClass::DiscreteGpuAudio;

    let untrapped_rejected = evaluate_gpu_vfio_pair(&gpu, &aud, &[]).is_err();
    gpu.has_restore_trap = true;
    aud.has_restore_trap = true;
    let trapped_accepted = evaluate_gpu_vfio_pair(&gpu, &aud, &[]).is_ok();
    untrapped_rejected && trapped_accepted
}

fn check_nested_caps_stub(backend: HypervisorBackend) -> bool {
    let base = NestedCaps {
        backend,
        nested_paging: true,
        iommu_passthrough: true,
        virtual_irq_accel: true,
        tso_mode: matches!(backend, HypervisorBackend::AmdSvm),
        cet_shadow_stack_virt: matches!(
            backend,
            HypervisorBackend::AmdSvm | HypervisorBackend::IntelVmx
        ),
        confidential_vm: true,
        max_depth: 2,
    };
    match negotiate_l2_caps(base, base, 2) {
        Ok(eff) => {
            eff.backend == backend
                && eff.iommu_passthrough
                && eff.nested_paging
                && eff.is_subset_of(base)
        }
        Err(_) => false,
    }
}

fn check_nested_mmio_poison_stub() -> bool {
    check_nested_mmio_read_u32(MMIO_POISON_32).is_err()
        && check_nested_mmio_read_u32(0x1234).is_ok()
}

fn check_nested_dma_isolation_stub() -> bool {
    let (l0, l1, l2, good_dma) = match (
        PhysRange::from_start_len(0x0010_0000, 0x0010_0000),
        PhysRange::from_start_len(0x0100_0000, 0x0010_0000),
        PhysRange::from_start_len(0x0200_0000, 0x0010_0000),
        PhysRange::from_start_len(0x0201_0000, 0x0000_2000),
    ) {
        (Ok(a), Ok(b), Ok(c), Ok(d)) => (a, b, c, d),
        _ => return false,
    };
    check_l1_l2_dma_isolation(l0, l1, l2, good_dma).is_ok()
        && check_l1_l2_dma_isolation(l0, l1, l2, l1).is_err()
}

/// Runs the deterministic stub simulation suite for a single device profile.
#[must_use]
pub fn run_device_stub_matrix(profile: &DeviceMatrixProfile) -> DeviceMatrixReport {
    let results = [
        StubCheckResult {
            kind: StubCheckKind::HostStorageDenylist,
            passed: check_host_storage_denylist_stub(),
            tier: VerificationTier::PassedEmulatedStub,
        },
        StubCheckResult {
            kind: StubCheckKind::OptInAllowlist,
            passed: check_opt_in_allowlist_stub(),
            tier: VerificationTier::PassedEmulatedStub,
        },
        StubCheckResult {
            kind: StubCheckKind::IommuGroupIsolation,
            passed: check_iommu_isolation_stub(),
            tier: VerificationTier::PassedEmulatedStub,
        },
        StubCheckResult {
            kind: StubCheckKind::GpuVfioRestoreTrap,
            passed: check_gpu_restore_trap_stub(profile.has_cyrene_rtx4090_pair),
            tier: VerificationTier::PassedEmulatedStub,
        },
        StubCheckResult {
            kind: StubCheckKind::NestedVirtCaps,
            passed: check_nested_caps_stub(profile.backend),
            tier: VerificationTier::PassedEmulatedStub,
        },
        StubCheckResult {
            kind: StubCheckKind::NestedMmioPoisonGuard,
            passed: check_nested_mmio_poison_stub(),
            tier: VerificationTier::PassedEmulatedStub,
        },
        StubCheckResult {
            kind: StubCheckKind::NestedDmaIsolation,
            passed: check_nested_dma_isolation_stub(),
            tier: VerificationTier::PassedEmulatedStub,
        },
        StubCheckResult {
            kind: StubCheckKind::PlatformDmaBounds,
            passed: profile.sample_device_dma_bits >= 32
                && profile.sample_device_dma_bits <= profile.platform_dma_bits,
            tier: VerificationTier::PassedEmulatedStub,
        },
    ];

    let mut passed: u32 = 0;
    let mut failed: u32 = 0;
    let mut i = 0;
    while i < results.len() {
        if results[i].passed {
            passed = passed.saturating_add(1);
        } else {
            failed = failed.saturating_add(1);
        }
        i += 1;
    }

    DeviceMatrixReport {
        target: profile.target,
        checks: results,
        passed_emulated_stub: passed,
        failed_stub: failed,
    }
}

/// Runs the stub simulation suite across Cyrene `x86_64`, Laptop `x86_64`, and ARM64 Tablet `aarch64`.
#[must_use]
pub fn run_3device_stub_matrix() -> [DeviceMatrixReport; 3] {
    [
        run_device_stub_matrix(&CYRENE_X86_64_MATRIX),
        run_device_stub_matrix(&LAPTOP_X86_64_MATRIX),
        run_device_stub_matrix(&TABLET_AARCH64_MATRIX),
    ]
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn all_three_device_stub_matrices_pass_with_honest_tiers() {
        let reports = run_3device_stub_matrix();
        for report in reports {
            assert_eq!(report.passed_emulated_stub, STUB_CHECK_COUNT as u32);
            assert_eq!(report.failed_stub, 0);
            for check in report.checks {
                assert!(check.passed);
                assert_eq!(check.tier, VerificationTier::PassedEmulatedStub);
            }
        }
    }
}
