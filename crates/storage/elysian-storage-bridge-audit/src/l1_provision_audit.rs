//! L1 `0bda:9210` NVMe provisioning wrong-device safety auditor (`82C`).

use crate::AuditError;

/// Protected host NVMe vendor ID (must never be formatted).
pub const HOST_DENY_VID: u16 = 0x144d;
/// First protected host NVMe product ID (`144d:a80a`).
pub const HOST_DENY_PID_A: u16 = 0xa80a;
/// Second protected host NVMe product ID (`144d:a80c`).
pub const HOST_DENY_PID_B: u16 = 0xa80c;

/// Authorized L1 Crucial NVMe bridge vendor ID (`0bda:9210`).
pub const L1_TARGET_VID: u16 = 0x0bda;
/// Authorized L1 Crucial NVMe bridge product ID (`0bda:9210`).
pub const L1_TARGET_PID: u16 = 0x9210;

/// Minimum allowed ZFS ashift for modern NVMe flash geometry.
pub const MIN_NVME_ASHIFT: u8 = 12;

/// Expected explicit confirmation sentinel prefix (never a drive serial).
pub const REQUIRED_SENTINEL: &str = "CONFIRM-L1-0BDA-9210-FORMAT";

/// Candidate target descriptor for L1 autonomous ZFS provisioning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L1ProvisionTarget<'a> {
    /// PCI/USB vendor ID.
    pub vid: u16,
    /// PCI/USB product ID.
    pub pid: u16,
    /// Device path or virtual image path under `/agents/elysian/vms/`.
    pub path: &'a str,
    /// Explicit operator confirmation sentinel.
    pub sentinel: &'a str,
    /// Whether this target is a virtual disk image rather than physical hardware.
    pub is_virtual_image: bool,
    /// Whether this device backs a mounted filesystem or `rpool`.
    pub is_mounted_or_rpool: bool,
    /// Requested ZFS ashift (must be `>= 12`).
    pub ashift: u8,
}

/// Pure scalar L1 format gate mirrored in Verus and Kani.
#[must_use]
pub const fn is_l1_format_permitted(
    vid: u16,
    pid: u16,
    has_explicit_sentinel: bool,
    is_virtual_image: bool,
    is_mounted_or_rpool: bool,
    ashift: u8,
) -> bool {
    let is_denied_host_nvme =
        vid == HOST_DENY_VID && (pid == HOST_DENY_PID_A || pid == HOST_DENY_PID_B);
    if is_mounted_or_rpool || is_denied_host_nvme || !has_explicit_sentinel {
        return false;
    }
    if ashift < MIN_NVME_ASHIFT {
        return false;
    }
    if is_virtual_image {
        return true;
    }
    vid == L1_TARGET_VID && pid == L1_TARGET_PID
}

/// Validates an L1 provisioning request before any destructive operation.
pub fn validate_l1_provision_target(target: L1ProvisionTarget<'_>) -> Result<(), AuditError> {
    let lower = target.path.to_ascii_lowercase();
    if target.path.is_empty() || target.path.contains('\0') {
        return Err(AuditError::InvalidPath);
    }
    if lower.contains("rpool") || lower.starts_with("/dev/sdd") || lower.contains("/boot") {
        return Err(AuditError::ProtectedTargetDenied);
    }
    if target.is_virtual_image
        && (!target.path.starts_with("/agents/elysian/vms/") || target.path.contains(".."))
    {
        return Err(AuditError::TraversalOrEscape);
    }
    let has_sentinel = target.sentinel == REQUIRED_SENTINEL;
    if !is_l1_format_permitted(
        target.vid,
        target.pid,
        has_sentinel,
        target.is_virtual_image,
        target.is_mounted_or_rpool,
        target.ashift,
    ) {
        return Err(AuditError::WrongProvisionTarget);
    }
    Ok(())
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn allows_authorized_0bda_9210_and_virtual_image() {
        assert_eq!(
            validate_l1_provision_target(L1ProvisionTarget {
                vid: L1_TARGET_VID,
                pid: L1_TARGET_PID,
                path: "/dev/disk/by-path/virtual-l1-nvme",
                sentinel: REQUIRED_SENTINEL,
                is_virtual_image: false,
                is_mounted_or_rpool: false,
                ashift: 12,
            }),
            Ok(())
        );
        assert_eq!(
            validate_l1_provision_target(L1ProvisionTarget {
                vid: 0x0000,
                pid: 0x0000,
                path: "/agents/elysian/vms/l1-nvme-test.img",
                sentinel: REQUIRED_SENTINEL,
                is_virtual_image: true,
                is_mounted_or_rpool: false,
                ashift: 12,
            }),
            Ok(())
        );
    }

    #[test]
    fn blocks_host_nvmes_missing_sentinel_rpool_and_low_ashift() {
        let denied = [
            L1ProvisionTarget {
                vid: HOST_DENY_VID,
                pid: HOST_DENY_PID_A,
                path: "/dev/nvme0n1",
                sentinel: REQUIRED_SENTINEL,
                is_virtual_image: false,
                is_mounted_or_rpool: false,
                ashift: 12,
            },
            L1ProvisionTarget {
                vid: HOST_DENY_VID,
                pid: HOST_DENY_PID_B,
                path: "/dev/nvme1n1",
                sentinel: REQUIRED_SENTINEL,
                is_virtual_image: true,
                is_mounted_or_rpool: false,
                ashift: 12,
            },
            L1ProvisionTarget {
                vid: L1_TARGET_VID,
                pid: L1_TARGET_PID,
                path: "/dev/nvme2n1",
                sentinel: "",
                is_virtual_image: false,
                is_mounted_or_rpool: false,
                ashift: 12,
            },
            L1ProvisionTarget {
                vid: L1_TARGET_VID,
                pid: L1_TARGET_PID,
                path: "/dev/nvme2n1",
                sentinel: REQUIRED_SENTINEL,
                is_virtual_image: false,
                is_mounted_or_rpool: true,
                ashift: 12,
            },
            L1ProvisionTarget {
                vid: L1_TARGET_VID,
                pid: L1_TARGET_PID,
                path: "/dev/nvme2n1",
                sentinel: REQUIRED_SENTINEL,
                is_virtual_image: false,
                is_mounted_or_rpool: false,
                ashift: 9,
            },
            L1ProvisionTarget {
                vid: 0x0000,
                pid: 0x0000,
                path: "/tmp/escape.img",
                sentinel: REQUIRED_SENTINEL,
                is_virtual_image: true,
                is_mounted_or_rpool: false,
                ashift: 12,
            },
            L1ProvisionTarget {
                vid: L1_TARGET_VID,
                pid: L1_TARGET_PID,
                path: "/dev/sdd1",
                sentinel: REQUIRED_SENTINEL,
                is_virtual_image: false,
                is_mounted_or_rpool: false,
                ashift: 12,
            },
        ];
        for t in denied {
            assert!(
                validate_l1_provision_target(t).is_err(),
                "expected deny for {t:?}"
            );
        }
    }
}
