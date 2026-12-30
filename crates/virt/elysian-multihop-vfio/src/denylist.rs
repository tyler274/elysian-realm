//! Dual-hop M28.6 host-storage denylist and opt-in allowlist for
//! `L0 -> L1 Elysia -> L2 Elysia` passthrough.

/// PCI vendor ID for Samsung NVMe controllers (`144d`).
pub const SAMSUNG_VENDOR_ID: u16 = 0x144d;
/// Permanently denylisted PCI device ID for Samsung 980 PRO (`144d:a80a`).
pub const SAMSUNG_980_PRO_DEVICE_ID: u16 = 0xa80a;
/// Permanently denylisted PCI device ID for Samsung 990 PRO (`144d:a80c`).
pub const SAMSUNG_990_PRO_DEVICE_ID: u16 = 0xa80c;

/// Opt-in PCI vendor ID for NVIDIA GeForce RTX 4090 (`10de`).
pub const RTX_4090_VENDOR_ID: u16 = 0x10de;
/// Opt-in PCI device ID for NVIDIA GeForce RTX 4090 (`10de:2684`).
pub const RTX_4090_DEVICE_ID: u16 = 0x2684;
/// Opt-in PCI device ID for paired RTX 4090 HDMI/DP audio (`10de:22ba`).
pub const RTX_4090_AUDIO_DEVICE_ID: u16 = 0x22ba;

/// Opt-in PCI vendor ID for AMD Raphael iGPU (`1002`).
pub const AMD_RAPHAEL_IGPU_VENDOR_ID: u16 = 0x1002;
/// Opt-in PCI device ID for AMD Raphael iGPU (`1002:13c0`).
pub const AMD_RAPHAEL_IGPU_DEVICE_ID: u16 = 0x13c0;

/// Opt-in vendor ID for Realtek RTL9210 USB3-to-NVMe bridge (`0bda`).
pub const RTL9210_VENDOR_ID: u16 = 0x0bda;
/// Opt-in device/product ID for Realtek RTL9210 USB3-to-NVMe bridge (`0bda:9210`).
pub const RTL9210_DEVICE_ID: u16 = 0x9210;

/// Passthrough hop in the 2-hop topology.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hop {
    /// Physical host (`L0`) binding a device into the `L1 Elysia` subhost.
    L0ToL1,
    /// Subhost (`L1 Elysia`) forwarding a device into the `L2 Elysia` guest.
    L1ToL2,
}

/// Hardware bus identifier for a passthrough candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceId {
    /// PCI/PCIe vendor and device identifier.
    Pci {
        /// 16-bit PCI vendor ID.
        vendor: u16,
        /// 16-bit PCI device ID.
        device: u16,
    },
    /// USB vendor and product identifier.
    Usb {
        /// 16-bit USB vendor ID.
        vendor: u16,
        /// 16-bit USB product ID.
        product: u16,
    },
}

/// Candidate device metadata evaluated at each passthrough hop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PassthroughCandidate<'a> {
    /// PCI or USB identifier.
    pub device: DeviceId,
    /// Assigned IOMMU group number (must be non-zero for PCI passthrough).
    pub iommu_group: u32,
    /// Optional backing ZFS pool name (for example `rpool` or `rpool/data`).
    pub pool_name: Option<&'a str>,
    /// Optional backing mount path (for example `/boot` or `/boot/efi`).
    pub mount_path: Option<&'a str>,
    /// Explicit operator opt-in required for allowlisted non-host devices.
    pub explicit_opt_in: bool,
}

/// Reason a passthrough candidate was rejected by the M28.6 policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenylistViolation {
    /// Candidate matches unconditionally denied host NVMe storage (`144d:a80a` or `144d:a80c`).
    DeniedHostStoragePci,
    /// Candidate backs or references the protected host ZFS pool (`rpool`).
    ProtectedPool,
    /// Candidate backs or references the protected boot mount (`/boot`).
    ProtectedBootMount,
    /// Device ID is zero or wildcard (`0x0000` or `0xffff`).
    InvalidDeviceId,
    /// PCI candidate lacks a valid non-zero IOMMU group assignment.
    InvalidIommuGroup,
    /// PCI candidate is not in the explicit opt-in allowlist.
    NotAllowlisted,
    /// Allowlisted PCI or USB candidate lacks explicit operator opt-in.
    MissingOptIn,
}

/// Returns `true` if `vendor:device` is unconditionally denied host storage.
#[must_use]
pub const fn is_denied_host_storage_pci(vendor: u16, device: u16) -> bool {
    vendor == SAMSUNG_VENDOR_ID
        && (device == SAMSUNG_980_PRO_DEVICE_ID || device == SAMSUNG_990_PRO_DEVICE_ID)
}

/// Returns `true` if `vendor:device` is in the opt-in Cyrene PCI allowlist.
#[must_use]
pub const fn is_opt_in_pci_allowlisted(vendor: u16, device: u16) -> bool {
    (vendor == RTX_4090_VENDOR_ID
        && (device == RTX_4090_DEVICE_ID || device == RTX_4090_AUDIO_DEVICE_ID))
        || (vendor == AMD_RAPHAEL_IGPU_VENDOR_ID && device == AMD_RAPHAEL_IGPU_DEVICE_ID)
        || (vendor == RTL9210_VENDOR_ID && device == RTL9210_DEVICE_ID)
}

/// Returns `true` if a pool name matches or descends from the protected `rpool`.
#[must_use]
pub fn is_protected_pool(name: &str) -> bool {
    let trimmed = name.trim().trim_start_matches('/');
    let mut lower = [0u8; 6];
    let bytes = trimmed.as_bytes();
    if bytes.len() < 5 {
        return false;
    }
    let prefix_len = 5;
    let mut i = 0;
    while i < prefix_len {
        lower[i] = bytes[i].to_ascii_lowercase();
        i += 1;
    }
    if &lower[..5] != b"rpool" {
        return false;
    }
    if bytes.len() == 5 {
        return true;
    }
    matches!(bytes[5], b'/' | b'@' | b':' | b' ')
}

/// Returns `true` if a mount path equals or resides beneath `/boot` after
/// canonicalizing redundant `/`, `.`, and `..` POSIX path segments.
///
/// Fails closed (`true`) if the path exceeds the fixed segment stack bound.
#[must_use]
pub fn is_protected_boot_mount(path: &str) -> bool {
    const MAX_SEGMENTS: usize = 64;
    let trimmed = path.trim();
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() || bytes[0] != b'/' {
        return false;
    }
    let mut segs: [&[u8]; MAX_SEGMENTS] = [&[]; MAX_SEGMENTS];
    let mut depth = 0usize;
    for part in bytes.split(|&b| b == b'/') {
        if part.is_empty() || part == b"." {
            continue;
        }
        if part == b".." {
            depth = depth.saturating_sub(1);
            continue;
        }
        if depth >= MAX_SEGMENTS {
            return true;
        }
        segs[depth] = part;
        depth += 1;
    }
    if depth == 0 {
        return false;
    }
    let first = segs[0];
    first.len() == 4 && first.eq_ignore_ascii_case(b"boot")
}

/// Returns `true` if paired GPU and HDMI/DP audio IDs match the RTX 4090 pair.
#[must_use]
pub const fn validate_paired_gpu_audio(gpu: DeviceId, audio: DeviceId) -> bool {
    matches!(
        (gpu, audio),
        (
            DeviceId::Pci {
                vendor: RTX_4090_VENDOR_ID,
                device: RTX_4090_DEVICE_ID,
            },
            DeviceId::Pci {
                vendor: RTX_4090_VENDOR_ID,
                device: RTX_4090_AUDIO_DEVICE_ID,
            },
        )
    )
}

const fn is_invalid_id_word(val: u16) -> bool {
    val == 0x0000 || val == 0xffff
}

/// Validates a passthrough candidate at a specific hop.
///
/// Both `Hop::L0ToL1` and `Hop::L1ToL2` enforce the identical M28.6 denylist,
/// protected pool/mount checks, and explicit opt-in requirements.
pub fn validate_device_for_hop(
    _hop: Hop,
    candidate: &PassthroughCandidate<'_>,
) -> Result<(), DenylistViolation> {
    match candidate.device {
        DeviceId::Pci { vendor, device } => {
            if is_denied_host_storage_pci(vendor, device) {
                return Err(DenylistViolation::DeniedHostStoragePci);
            }
            if is_invalid_id_word(vendor) || is_invalid_id_word(device) {
                return Err(DenylistViolation::InvalidDeviceId);
            }
            if let Some(pool) = candidate.pool_name
                && is_protected_pool(pool)
            {
                return Err(DenylistViolation::ProtectedPool);
            }
            if let Some(mount) = candidate.mount_path
                && is_protected_boot_mount(mount)
            {
                return Err(DenylistViolation::ProtectedBootMount);
            }
            if candidate.iommu_group == 0 {
                return Err(DenylistViolation::InvalidIommuGroup);
            }
            if !is_opt_in_pci_allowlisted(vendor, device) {
                return Err(DenylistViolation::NotAllowlisted);
            }
            if !candidate.explicit_opt_in {
                return Err(DenylistViolation::MissingOptIn);
            }
            Ok(())
        }
        DeviceId::Usb { vendor, product } => {
            if is_invalid_id_word(vendor) || is_invalid_id_word(product) {
                return Err(DenylistViolation::InvalidDeviceId);
            }
            if let Some(pool) = candidate.pool_name
                && is_protected_pool(pool)
            {
                return Err(DenylistViolation::ProtectedPool);
            }
            if let Some(mount) = candidate.mount_path
                && is_protected_boot_mount(mount)
            {
                return Err(DenylistViolation::ProtectedBootMount);
            }
            if !candidate.explicit_opt_in {
                return Err(DenylistViolation::MissingOptIn);
            }
            Ok(())
        }
    }
}

/// Validates a passthrough candidate at both `Hop::L0ToL1` and `Hop::L1ToL2`.
pub fn validate_multihop_device(
    candidate: &PassthroughCandidate<'_>,
) -> Result<(), DenylistViolation> {
    validate_device_for_hop(Hop::L0ToL1, candidate)?;
    validate_device_for_hop(Hop::L1ToL2, candidate)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opt_in_pci(vendor: u16, device: u16) -> PassthroughCandidate<'static> {
        PassthroughCandidate {
            device: DeviceId::Pci { vendor, device },
            iommu_group: 12,
            pool_name: None,
            mount_path: None,
            explicit_opt_in: true,
        }
    }

    #[test]
    fn blocks_host_nvme_at_both_hops_even_with_opt_in() {
        for dev in [SAMSUNG_980_PRO_DEVICE_ID, SAMSUNG_990_PRO_DEVICE_ID] {
            let cand = opt_in_pci(SAMSUNG_VENDOR_ID, dev);
            assert_eq!(
                validate_device_for_hop(Hop::L0ToL1, &cand),
                Err(DenylistViolation::DeniedHostStoragePci)
            );
            assert_eq!(
                validate_device_for_hop(Hop::L1ToL2, &cand),
                Err(DenylistViolation::DeniedHostStoragePci)
            );
            assert_eq!(
                validate_multihop_device(&cand),
                Err(DenylistViolation::DeniedHostStoragePci)
            );
        }
    }

    #[test]
    fn blocks_rpool_and_boot_at_both_hops() {
        for pool in ["rpool", "RPOOL", "rpool/root", "rpool@snap", " /rpool/nix "] {
            let mut cand = opt_in_pci(RTL9210_VENDOR_ID, RTL9210_DEVICE_ID);
            cand.pool_name = Some(pool);
            assert_eq!(
                validate_device_for_hop(Hop::L0ToL1, &cand),
                Err(DenylistViolation::ProtectedPool)
            );
            assert_eq!(
                validate_device_for_hop(Hop::L1ToL2, &cand),
                Err(DenylistViolation::ProtectedPool)
            );
        }
        assert!(!is_protected_pool("rpool2"));
        assert!(!is_protected_pool("elysia-zfs"));

        for mount in [
            "/boot",
            "/BOOT",
            "//boot",
            "/./boot",
            "/tmp/../boot/efi",
            "/boot/efi",
            " /boot/kernels ",
        ] {
            let mut cand = PassthroughCandidate {
                device: DeviceId::Usb {
                    vendor: RTL9210_VENDOR_ID,
                    product: RTL9210_DEVICE_ID,
                },
                iommu_group: 0,
                pool_name: None,
                mount_path: Some(mount),
                explicit_opt_in: true,
            };
            assert_eq!(
                validate_device_for_hop(Hop::L0ToL1, &cand),
                Err(DenylistViolation::ProtectedBootMount)
            );
            assert_eq!(
                validate_device_for_hop(Hop::L1ToL2, &cand),
                Err(DenylistViolation::ProtectedBootMount)
            );
            cand.mount_path = Some("/bootstrap");
            assert_eq!(validate_multihop_device(&cand), Ok(()));
        }
    }

    #[test]
    fn allows_opt_in_devices_and_rejects_without_opt_in() {
        for (v, d) in [
            (RTX_4090_VENDOR_ID, RTX_4090_DEVICE_ID),
            (RTX_4090_VENDOR_ID, RTX_4090_AUDIO_DEVICE_ID),
            (AMD_RAPHAEL_IGPU_VENDOR_ID, AMD_RAPHAEL_IGPU_DEVICE_ID),
            (RTL9210_VENDOR_ID, RTL9210_DEVICE_ID),
        ] {
            let mut cand = opt_in_pci(v, d);
            assert_eq!(validate_multihop_device(&cand), Ok(()));
            cand.explicit_opt_in = false;
            assert_eq!(
                validate_multihop_device(&cand),
                Err(DenylistViolation::MissingOptIn)
            );
        }

        let mut zero_grp = opt_in_pci(RTX_4090_VENDOR_ID, RTX_4090_DEVICE_ID);
        zero_grp.iommu_group = 0;
        assert_eq!(
            validate_multihop_device(&zero_grp),
            Err(DenylistViolation::InvalidIommuGroup)
        );

        let unknown = opt_in_pci(0x8086, 0x1234);
        assert_eq!(
            validate_multihop_device(&unknown),
            Err(DenylistViolation::NotAllowlisted)
        );

        let bad_usb = PassthroughCandidate {
            device: DeviceId::Usb {
                vendor: 0xffff,
                product: 0x0001,
            },
            iommu_group: 0,
            pool_name: None,
            mount_path: None,
            explicit_opt_in: true,
        };
        assert_eq!(
            validate_multihop_device(&bad_usb),
            Err(DenylistViolation::InvalidDeviceId)
        );
    }

    #[test]
    fn validates_paired_rtx_4090_audio() {
        assert!(validate_paired_gpu_audio(
            DeviceId::Pci {
                vendor: RTX_4090_VENDOR_ID,
                device: RTX_4090_DEVICE_ID,
            },
            DeviceId::Pci {
                vendor: RTX_4090_VENDOR_ID,
                device: RTX_4090_AUDIO_DEVICE_ID,
            },
        ));
        assert!(!validate_paired_gpu_audio(
            DeviceId::Pci {
                vendor: RTX_4090_VENDOR_ID,
                device: RTX_4090_DEVICE_ID,
            },
            DeviceId::Pci {
                vendor: AMD_RAPHAEL_IGPU_VENDOR_ID,
                device: AMD_RAPHAEL_IGPU_DEVICE_ID,
            },
        ));
    }
}
