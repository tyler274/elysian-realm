//! Standalone multi-machine reference hardware matrix validator and profile
//! oracle for Elysian Realm (`DAB-718`).
//!
//! Covers Cyrene (AMD Zen 5 `9950X3D`), ThinkPad P16 Gen 2 (`21FA002TUS`), and
//! Surface Pro 11 (`X1E80100`) with strict, zero-allocation validation rules.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(kani)]
mod kani_proofs;
pub mod sandbox_profiles;

/// Maximum supported logical core count per profile.
pub const MAX_LOGICAL_CORES: u16 = 256;
/// Minimum supported DMA/IOMMU physical addressing width in bits.
pub const MIN_DMA_BITS: u8 = 32;
/// Maximum supported DMA/IOMMU physical addressing width in bits.
pub const MAX_DMA_BITS: u8 = 57;
/// Minimum valid junction temperature limit in Celsius.
pub const MIN_TJ_MAX_C: u8 = 65;
/// Maximum valid junction temperature limit in Celsius.
pub const MAX_TJ_MAX_C: u8 = 115;

/// CPU instruction set architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    /// 64-bit x86 (`amd64`).
    X86_64,
    /// 64-bit ARM (`arm64`).
    Aarch64,
}

/// Platform firmware interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirmwareKind {
    /// Legacy BIOS (unsupported by Elysian Realm profiles).
    LegacyBios,
    /// UEFI with ACPI tables.
    UefiAcpi,
    /// UEFI with Flattened Device Tree (OFW/DT).
    UefiDeviceTree,
    /// UEFI providing both ACPI and Device Tree handoff options.
    UefiAcpiOrDeviceTree,
}

/// CPU cluster efficiency/cache class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClusterClass {
    /// AMD X3D / large 3D V-Cache performance CCD.
    VCachePerf,
    /// High-frequency CCD.
    FreqPerf,
    /// Intel/ARM performance cores.
    Performance,
    /// Intel/ARM efficiency cores.
    Efficiency,
    /// Low-power island efficiency cores.
    LowPowerEfficiency,
}

/// Single asymmetric CPU cluster descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuCluster {
    /// Cluster identifier (unique within a profile).
    pub id: u8,
    /// Efficiency/cache class.
    pub class: ClusterClass,
    /// Physical cores in this cluster.
    pub cores: u8,
    /// Hardware threads per core (1 or 2).
    pub threads_per_core: u8,
}

/// Hardware bus transport for an attached device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BusKind {
    /// PCI Express.
    Pcie,
    /// USB 2.0/3.x.
    Usb,
    /// Thunderbolt 4 / USB4.
    Usb4Tb4,
    /// SoC platform / MMIO / DeviceTree node.
    Platform,
}

/// Functional role of a device slot inside a profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceRole {
    /// Primary discrete or integrated GPU.
    Gpu,
    /// Wired Ethernet NIC.
    Ethernet,
    /// Wi-Fi / wireless LAN controller.
    Wifi,
    /// Bluetooth controller.
    Bluetooth,
    /// Primary audio interface.
    Audio,
    /// Primary NVMe / storage controller.
    Storage,
    /// External high-speed dock / tunnel controller.
    Thunderbolt,
}

/// Minimal device descriptor for matrix validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceSpec {
    /// Functional role (must be unique per profile).
    pub role: DeviceRole,
    /// Transport bus.
    pub bus: BusKind,
    /// PCI/USB vendor ID (0 allowed only for `BusKind::Platform`).
    pub vendor_id: u16,
    /// PCI/USB product/device ID (0 allowed only for `BusKind::Platform`).
    pub product_id: u16,
    /// Required DMA addressing width in bits.
    pub dma_bits: u8,
    /// Whether bare-metal bring-up has been verified on this exact silicon.
    pub silicon_verified: bool,
}

/// Platform power and thermal envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PowerEnvelope {
    /// Idle package draw in watts.
    pub idle_w: u16,
    /// Balanced/sustained draw in watts.
    pub balanced_w: u16,
    /// Peak performance draw in watts.
    pub perf_w: u16,
    /// Junction temperature limit in Celsius.
    pub tj_max_c: u8,
}

/// Complete immutable hardware profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardwareProfile<'a> {
    /// Stable profile identifier.
    pub id: &'a str,
    /// Human-readable machine name.
    pub name: &'a str,
    /// Instruction set architecture.
    pub arch: Arch,
    /// Firmware handoff interface.
    pub firmware: FirmwareKind,
    /// Declared total logical CPU count (must match sum of clusters).
    pub total_logical_cpus: u16,
    /// Whether platform supports USB4 / Thunderbolt 4 tunneling.
    pub supports_usb4_tb4: bool,
    /// Whether platform mandates IOMMU isolation for DMA-capable external devices.
    pub requires_iommu: bool,
    /// Platform DMA addressing width in bits.
    pub platform_dma_bits: u8,
    /// Power and thermal envelope.
    pub power: PowerEnvelope,
    /// Asymmetric CPU clusters.
    pub clusters: &'a [CpuCluster],
    /// Reference devices.
    pub devices: &'a [DeviceSpec],
}

/// Fail-closed validation error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileError {
    /// Empty profile ID or name.
    EmptyIdentifier,
    /// Legacy BIOS is disallowed.
    UnsupportedLegacyBios,
    /// Firmware type incompatible with CPU architecture.
    ArchFirmwareMismatch,
    /// Profile declares zero CPU clusters.
    NoCpuClusters,
    /// Duplicate CPU cluster identifier.
    DuplicateClusterId(u8),
    /// Cluster has zero cores or invalid threads-per-core.
    InvalidClusterTopology(u8),
    /// Arithmetic overflow computing total logical CPUs.
    CpuCountOverflow,
    /// Declared total logical CPUs does not match cluster sum.
    CpuCountMismatch {
        /// Declared count.
        declared: u16,
        /// Computed sum.
        computed: u16,
    },
    /// Logical CPU count exceeds `MAX_LOGICAL_CORES`.
    CpuCountTooLarge(u16),
    /// Platform DMA addressing width out of valid range.
    InvalidPlatformDmaBits(u8),
    /// Power or thermal envelope violates monotonic or safe bounds.
    InvalidPowerEnvelope,
    /// Profile contains zero devices.
    NoDevices,
    /// Duplicate device role within the same profile.
    DuplicateDeviceRole(DeviceRole),
    /// Non-platform device has zero vendor or product ID.
    MissingDeviceIds(DeviceRole),
    /// Device requires USB4/TB4 on a platform that does not support it.
    UnsupportedUsb4Tb4(DeviceRole),
    /// Device DMA width is invalid or exceeds platform DMA addressing width.
    DeviceDmaExceedsPlatform {
        /// Role of the offending device.
        role: DeviceRole,
        /// Device DMA width in bits.
        device_bits: u8,
        /// Platform DMA width in bits.
        platform_bits: u8,
    },
}

/// Summary compatibility report comparing two profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompatibilityReport {
    /// Both profiles share the same CPU architecture.
    pub same_arch: bool,
    /// Both profiles share a compatible firmware mode.
    pub firmware_compatible: bool,
    /// Both profiles have valid asymmetric CPU topology.
    pub both_valid: bool,
    /// Logical CPU count difference (absolute).
    pub cpu_delta: u16,
    /// Number of matching device roles present in both profiles.
    pub shared_roles: u8,
    /// Number of silicon-verified devices in the right-hand profile.
    pub target_silicon_verified: u8,
}

/// Validate a single hardware profile against all structural and safety rules.
pub fn validate_profile(profile: &HardwareProfile<'_>) -> Result<(), ProfileError> {
    if profile.id.is_empty() || profile.name.is_empty() {
        return Err(ProfileError::EmptyIdentifier);
    }

    match (profile.arch, profile.firmware) {
        (_, FirmwareKind::LegacyBios) => return Err(ProfileError::UnsupportedLegacyBios),
        (Arch::X86_64, FirmwareKind::UefiAcpi) => {}
        (Arch::X86_64, _) => return Err(ProfileError::ArchFirmwareMismatch),
        (
            Arch::Aarch64,
            FirmwareKind::UefiAcpi
            | FirmwareKind::UefiDeviceTree
            | FirmwareKind::UefiAcpiOrDeviceTree,
        ) => {}
    }

    if profile.clusters.is_empty() {
        return Err(ProfileError::NoCpuClusters);
    }

    let mut computed_cpus: u16 = 0;
    let mut i = 0;
    while i < profile.clusters.len() {
        let cl = profile.clusters[i];
        if cl.cores == 0 || (cl.threads_per_core != 1 && cl.threads_per_core != 2) {
            return Err(ProfileError::InvalidClusterTopology(cl.id));
        }
        let mut j = i + 1;
        while j < profile.clusters.len() {
            if profile.clusters[j].id == cl.id {
                return Err(ProfileError::DuplicateClusterId(cl.id));
            }
            j += 1;
        }
        let logical = (cl.cores as u16)
            .checked_mul(cl.threads_per_core as u16)
            .ok_or(ProfileError::CpuCountOverflow)?;
        computed_cpus = computed_cpus
            .checked_add(logical)
            .ok_or(ProfileError::CpuCountOverflow)?;
        i += 1;
    }

    if computed_cpus > MAX_LOGICAL_CORES {
        return Err(ProfileError::CpuCountTooLarge(computed_cpus));
    }
    if computed_cpus != profile.total_logical_cpus {
        return Err(ProfileError::CpuCountMismatch {
            declared: profile.total_logical_cpus,
            computed: computed_cpus,
        });
    }

    if !(MIN_DMA_BITS..=MAX_DMA_BITS).contains(&profile.platform_dma_bits) {
        return Err(ProfileError::InvalidPlatformDmaBits(
            profile.platform_dma_bits,
        ));
    }

    if !is_valid_power_envelope(profile.power) {
        return Err(ProfileError::InvalidPowerEnvelope);
    }

    if profile.devices.is_empty() {
        return Err(ProfileError::NoDevices);
    }

    let mut d = 0;
    while d < profile.devices.len() {
        let dev = profile.devices[d];
        let mut k = d + 1;
        while k < profile.devices.len() {
            if profile.devices[k].role == dev.role {
                return Err(ProfileError::DuplicateDeviceRole(dev.role));
            }
            k += 1;
        }
        if dev.bus != BusKind::Platform && (dev.vendor_id == 0 || dev.product_id == 0) {
            return Err(ProfileError::MissingDeviceIds(dev.role));
        }
        if dev.bus == BusKind::Usb4Tb4 && !profile.supports_usb4_tb4 {
            return Err(ProfileError::UnsupportedUsb4Tb4(dev.role));
        }
        if dev.dma_bits < MIN_DMA_BITS || dev.dma_bits > profile.platform_dma_bits {
            return Err(ProfileError::DeviceDmaExceedsPlatform {
                role: dev.role,
                device_bits: dev.dma_bits,
                platform_bits: profile.platform_dma_bits,
            });
        }
        d += 1;
    }

    Ok(())
}

/// Check power/thermal envelope monotonicity and safe bounds.
pub const fn is_valid_power_envelope(p: PowerEnvelope) -> bool {
    p.idle_w > 0
        && p.idle_w < p.balanced_w
        && p.balanced_w <= p.perf_w
        && p.tj_max_c >= MIN_TJ_MAX_C
        && p.tj_max_c <= MAX_TJ_MAX_C
}

/// Return true if two firmware descriptors share a compatible UEFI handoff path.
pub const fn firmware_compatible(a: FirmwareKind, b: FirmwareKind) -> bool {
    match (a, b) {
        (FirmwareKind::LegacyBios, _) | (_, FirmwareKind::LegacyBios) => false,
        (FirmwareKind::UefiAcpi, FirmwareKind::UefiAcpi) => true,
        (FirmwareKind::UefiDeviceTree, FirmwareKind::UefiDeviceTree) => true,
        (FirmwareKind::UefiAcpiOrDeviceTree, _) | (_, FirmwareKind::UefiAcpiOrDeviceTree) => true,
        _ => false,
    }
}

/// Compare two hardware profiles and summarize compatibility metrics.
pub fn compare_profiles(
    source: &HardwareProfile<'_>,
    target: &HardwareProfile<'_>,
) -> CompatibilityReport {
    let both_valid = validate_profile(source).is_ok() && validate_profile(target).is_ok();
    let cpu_delta = source
        .total_logical_cpus
        .abs_diff(target.total_logical_cpus);
    let mut shared_roles: u8 = 0;
    let mut i = 0;
    while i < source.devices.len() {
        let role = source.devices[i].role;
        let mut j = 0;
        while j < target.devices.len() {
            if target.devices[j].role == role {
                shared_roles = shared_roles.saturating_add(1);
                break;
            }
            j += 1;
        }
        i += 1;
    }
    let mut target_silicon_verified: u8 = 0;
    let mut t = 0;
    while t < target.devices.len() {
        if target.devices[t].silicon_verified {
            target_silicon_verified = target_silicon_verified.saturating_add(1);
        }
        t += 1;
    }
    CompatibilityReport {
        same_arch: source.arch == target.arch,
        firmware_compatible: firmware_compatible(source.firmware, target.firmware),
        both_valid,
        cpu_delta,
        shared_roles,
        target_silicon_verified,
    }
}

const CYRENE_CLUSTERS: [CpuCluster; 2] = [
    CpuCluster {
        id: 0,
        class: ClusterClass::VCachePerf,
        cores: 8,
        threads_per_core: 2,
    },
    CpuCluster {
        id: 1,
        class: ClusterClass::FreqPerf,
        cores: 8,
        threads_per_core: 2,
    },
];

const CYRENE_DEVICES: [DeviceSpec; 5] = [
    DeviceSpec {
        role: DeviceRole::Gpu,
        bus: BusKind::Pcie,
        vendor_id: 0x10de,
        product_id: 0x2b85,
        dma_bits: 48,
        silicon_verified: false,
    },
    DeviceSpec {
        role: DeviceRole::Ethernet,
        bus: BusKind::Pcie,
        vendor_id: 0x10ec,
        product_id: 0x8126,
        dma_bits: 48,
        silicon_verified: false,
    },
    DeviceSpec {
        role: DeviceRole::Wifi,
        bus: BusKind::Pcie,
        vendor_id: 0x14c3,
        product_id: 0x7925,
        dma_bits: 48,
        silicon_verified: false,
    },
    DeviceSpec {
        role: DeviceRole::Bluetooth,
        bus: BusKind::Usb,
        vendor_id: 0x0e8d,
        product_id: 0x0717,
        dma_bits: 32,
        silicon_verified: false,
    },
    DeviceSpec {
        role: DeviceRole::Audio,
        bus: BusKind::Usb,
        vendor_id: 0x1235,
        product_id: 0x821a,
        dma_bits: 32,
        silicon_verified: false,
    },
];

const THINKPAD_P16_CLUSTERS: [CpuCluster; 3] = [
    CpuCluster {
        id: 0,
        class: ClusterClass::Performance,
        cores: 8,
        threads_per_core: 2,
    },
    CpuCluster {
        id: 1,
        class: ClusterClass::Efficiency,
        cores: 16,
        threads_per_core: 1,
    },
    CpuCluster {
        id: 2,
        class: ClusterClass::LowPowerEfficiency,
        cores: 2,
        threads_per_core: 1,
    },
];

const THINKPAD_P16_DEVICES: [DeviceSpec; 3] = [
    DeviceSpec {
        role: DeviceRole::Gpu,
        bus: BusKind::Pcie,
        vendor_id: 0x10de,
        product_id: 0x27b2,
        dma_bits: 46,
        silicon_verified: false,
    },
    DeviceSpec {
        role: DeviceRole::Thunderbolt,
        bus: BusKind::Usb4Tb4,
        vendor_id: 0x8086,
        product_id: 0x7ec2,
        dma_bits: 46,
        silicon_verified: false,
    },
    DeviceSpec {
        role: DeviceRole::Storage,
        bus: BusKind::Pcie,
        vendor_id: 0x144d,
        product_id: 0xa80c,
        dma_bits: 46,
        silicon_verified: false,
    },
];

const SURFACE_PRO_11_CLUSTERS: [CpuCluster; 2] = [
    CpuCluster {
        id: 0,
        class: ClusterClass::Performance,
        cores: 8,
        threads_per_core: 1,
    },
    CpuCluster {
        id: 1,
        class: ClusterClass::Efficiency,
        cores: 4,
        threads_per_core: 1,
    },
];

const SURFACE_PRO_11_DEVICES: [DeviceSpec; 3] = [
    DeviceSpec {
        role: DeviceRole::Gpu,
        bus: BusKind::Platform,
        vendor_id: 0,
        product_id: 0,
        dma_bits: 40,
        silicon_verified: false,
    },
    DeviceSpec {
        role: DeviceRole::Thunderbolt,
        bus: BusKind::Usb4Tb4,
        vendor_id: 0x17cb,
        product_id: 0x8010,
        dma_bits: 40,
        silicon_verified: false,
    },
    DeviceSpec {
        role: DeviceRole::Wifi,
        bus: BusKind::Pcie,
        vendor_id: 0x17cb,
        product_id: 0x1107,
        dma_bits: 40,
        silicon_verified: false,
    },
];

/// Canonical Cyrene desktop reference profile (AMD Zen 5 9950X3D + RTX 5090).
pub const CYRENE_PROFILE: HardwareProfile<'static> = HardwareProfile {
    id: "cyrene-zen5-9950x3d",
    name: "Cyrene (AMD Zen 5 9950X3D + RTX 5090)",
    arch: Arch::X86_64,
    firmware: FirmwareKind::UefiAcpi,
    total_logical_cpus: 32,
    supports_usb4_tb4: false,
    requires_iommu: true,
    platform_dma_bits: 48,
    power: PowerEnvelope {
        idle_w: 45,
        balanced_w: 170,
        perf_w: 230,
        tj_max_c: 95,
    },
    clusters: &CYRENE_CLUSTERS,
    devices: &CYRENE_DEVICES,
};

/// Canonical ThinkPad P16 Gen 2 (`21FA002TUS`) mobile workstation reference profile.
pub const THINKPAD_P16_GEN2_PROFILE: HardwareProfile<'static> = HardwareProfile {
    id: "thinkpad-p16-gen2-21fa002tus",
    name: "ThinkPad P16 Gen 2 (21FA002TUS)",
    arch: Arch::X86_64,
    firmware: FirmwareKind::UefiAcpi,
    total_logical_cpus: 34,
    supports_usb4_tb4: true,
    requires_iommu: true,
    platform_dma_bits: 46,
    power: PowerEnvelope {
        idle_w: 12,
        balanced_w: 55,
        perf_w: 157,
        tj_max_c: 100,
    },
    clusters: &THINKPAD_P16_CLUSTERS,
    devices: &THINKPAD_P16_DEVICES,
};

/// Canonical Surface Pro 11 (`X1E80100`) ARM64 tablet reference profile.
pub const SURFACE_PRO_11_PROFILE: HardwareProfile<'static> = HardwareProfile {
    id: "surface-pro-11-x1e80100",
    name: "Surface Pro 11 (Snapdragon X Elite X1E80100)",
    arch: Arch::Aarch64,
    firmware: FirmwareKind::UefiAcpiOrDeviceTree,
    total_logical_cpus: 12,
    supports_usb4_tb4: true,
    requires_iommu: true,
    platform_dma_bits: 40,
    power: PowerEnvelope {
        idle_w: 4,
        balanced_w: 23,
        perf_w: 45,
        tj_max_c: 95,
    },
    clusters: &SURFACE_PRO_11_CLUSTERS,
    devices: &SURFACE_PRO_11_DEVICES,
};

/// Return all canonical reference hardware profiles.
pub const fn canonical_profiles() -> [HardwareProfile<'static>; 3] {
    [
        CYRENE_PROFILE,
        THINKPAD_P16_GEN2_PROFILE,
        SURFACE_PRO_11_PROFILE,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_profiles_all_valid() {
        for profile in canonical_profiles() {
            assert_eq!(validate_profile(&profile), Ok(()), "profile {}", profile.id);
        }
    }

    #[test]
    fn profile_oracle_comparisons() {
        let cmp_x86 = compare_profiles(&CYRENE_PROFILE, &THINKPAD_P16_GEN2_PROFILE);
        assert!(cmp_x86.both_valid);
        assert!(cmp_x86.same_arch);
        assert!(cmp_x86.firmware_compatible);
        assert_eq!(cmp_x86.cpu_delta, 2);
        assert_eq!(cmp_x86.shared_roles, 1);
        assert_eq!(cmp_x86.target_silicon_verified, 0);

        let cmp_arm = compare_profiles(&CYRENE_PROFILE, &SURFACE_PRO_11_PROFILE);
        assert!(cmp_arm.both_valid);
        assert!(!cmp_arm.same_arch);
        assert!(cmp_arm.firmware_compatible);
        assert_eq!(cmp_arm.cpu_delta, 20);
        assert_eq!(cmp_arm.shared_roles, 2);
    }

    #[test]
    fn rejects_invalid_firmware_and_arch_mismatch() {
        let mut p = CYRENE_PROFILE;
        p.firmware = FirmwareKind::LegacyBios;
        assert_eq!(
            validate_profile(&p),
            Err(ProfileError::UnsupportedLegacyBios)
        );
        p.firmware = FirmwareKind::UefiDeviceTree;
        assert_eq!(
            validate_profile(&p),
            Err(ProfileError::ArchFirmwareMismatch)
        );
    }

    #[test]
    fn rejects_cpu_mismatch_and_duplicate_cluster() {
        let mut p = CYRENE_PROFILE;
        p.total_logical_cpus = 16;
        assert_eq!(
            validate_profile(&p),
            Err(ProfileError::CpuCountMismatch {
                declared: 16,
                computed: 32,
            })
        );

        let dup_clusters = [
            CpuCluster {
                id: 7,
                class: ClusterClass::VCachePerf,
                cores: 4,
                threads_per_core: 2,
            },
            CpuCluster {
                id: 7,
                class: ClusterClass::FreqPerf,
                cores: 4,
                threads_per_core: 2,
            },
        ];
        p = CYRENE_PROFILE;
        p.clusters = &dup_clusters;
        p.total_logical_cpus = 16;
        assert_eq!(
            validate_profile(&p),
            Err(ProfileError::DuplicateClusterId(7))
        );
    }

    #[test]
    fn rejects_duplicate_role_dma_overflow_and_bad_power() {
        let bad_devs = [
            DeviceSpec {
                role: DeviceRole::Gpu,
                bus: BusKind::Pcie,
                vendor_id: 0x10de,
                product_id: 0x2b85,
                dma_bits: 48,
                silicon_verified: false,
            },
            DeviceSpec {
                role: DeviceRole::Gpu,
                bus: BusKind::Pcie,
                vendor_id: 0x1002,
                product_id: 0x1640,
                dma_bits: 48,
                silicon_verified: false,
            },
        ];
        let mut p = CYRENE_PROFILE;
        p.devices = &bad_devs;
        assert_eq!(
            validate_profile(&p),
            Err(ProfileError::DuplicateDeviceRole(DeviceRole::Gpu))
        );

        let dma_dev = [DeviceSpec {
            role: DeviceRole::Gpu,
            bus: BusKind::Pcie,
            vendor_id: 0x10de,
            product_id: 0x2b85,
            dma_bits: 52,
            silicon_verified: false,
        }];
        p.devices = &dma_dev;
        assert_eq!(
            validate_profile(&p),
            Err(ProfileError::DeviceDmaExceedsPlatform {
                role: DeviceRole::Gpu,
                device_bits: 52,
                platform_bits: 48,
            })
        );

        let tb4_dev = [DeviceSpec {
            role: DeviceRole::Thunderbolt,
            bus: BusKind::Usb4Tb4,
            vendor_id: 0x8086,
            product_id: 0x7ec2,
            dma_bits: 48,
            silicon_verified: false,
        }];
        p.devices = &tb4_dev;
        assert_eq!(
            validate_profile(&p),
            Err(ProfileError::UnsupportedUsb4Tb4(DeviceRole::Thunderbolt))
        );

        p = CYRENE_PROFILE;
        p.power = PowerEnvelope {
            idle_w: 80,
            balanced_w: 60,
            perf_w: 200,
            tj_max_c: 95,
        };
        assert_eq!(
            validate_profile(&p),
            Err(ProfileError::InvalidPowerEnvelope)
        );
    }
}
