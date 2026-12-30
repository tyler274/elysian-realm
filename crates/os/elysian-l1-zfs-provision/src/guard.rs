//! Fail-closed provisioning target guards and pure-data OpenZFS plan builder
//! (`DAB-1489`, `M30.3`).
//!
//! Composes [`elysian_cutover_gate::evaluate_host_storage_denylist`] and
//! [`elysian_cutover_gate::evaluate_passthrough_candidate`].

use crate::layout::{
    DEFAULT_ENCRYPTION_CIPHER, DEFAULT_KEY_FORMAT, DatasetSpec, L1_ASHIFT, L1_CHILD_SPECS,
    L1_POOL_NAME, L1_ROOT_DATASET, MAX_VIRTUAL_IMAGE_BYTES, MIN_VIRTUAL_IMAGE_BYTES,
    PROVISION_SENTINEL, SECTOR_4K_MASK, VM_DISK_DIR_PREFIX, validate_pool_config,
};
use elysian_cutover_gate::{
    BusTransport, DeviceClass, OPTIN_RTL9210_DEVICE, OPTIN_RTL9210_VENDOR, PassthroughCandidate,
    PciBdf, PciId, PolicyError, StorageBackingRole, evaluate_host_storage_denylist,
    evaluate_passthrough_candidate,
};

/// Errors emitted while validating a provisioning target or building a plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProvisionError {
    /// Pool name collides with a protected host pool, `ashift < 12`, encryption disabled, or bad `keylocation`.
    InvalidPoolConfig,
    /// Virtual NVMe image path violates `/agents/elysian/vms/` confinement or traversal rules.
    InvalidVirtualImagePath,
    /// Virtual NVMe image size is out of `[64 MiB, 4 TiB]` or not 4 KiB-aligned.
    InvalidVirtualImageSize,
    /// Rejected by the `M28.6` `elysian-cutover-gate` host-storage denylist or opt-in policy.
    CutoverPolicyDenied(PolicyError),
    /// Real-device target does not match exact RTL9210 USB3 bridge ID `0bda:9210`.
    UnexpectedRealDeviceId,
    /// Real-device target is currently a member of host `rpool` or `agents`.
    TargetIsHostPoolMember,
    /// Real-device target currently has mounted partitions.
    TargetHasMountedPartitions,
    /// Missing or mismatched explicit operator sentinel for real `0bda:9210` provisioning.
    MissingOrBadSentinel,
}

/// Discriminated mode for a validated provisioning plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetMode {
    /// Sparse or preallocated virtual NVMe image under `/agents/elysian/vms/`.
    VirtualNvmeImage,
    /// Real `0bda:9210` USB3 NVMe bridge passed `M28.6` denylist + sentinel check.
    RealUsbNvme0bda9210,
}

/// Provisioning target descriptor before validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProvisionTarget<'a> {
    /// Virtual NVMe disk image confined strictly under `/agents/elysian/vms/`.
    VirtualNvmeImage {
        /// Absolute path starting with `/agents/elysian/vms/`.
        image_path: &'a str,
        /// Image size in bytes (4 KiB-aligned, `[64 MiB, 4 TiB]`).
        size_bytes: u64,
    },
    /// Physical RTL9210 (`0bda:9210`) USB3 NVMe bridge.
    RealUsbNvme0bda9210 {
        /// Observed USB/PCI vendor and product identifier pair.
        id: PciId,
        /// Optional associated PCI BDF (checked against `host_backing_bdfs`).
        bdf: Option<PciBdf>,
        /// Host storage backing role reported by discovery.
        backing: StorageBackingRole,
        /// Explicit operator opt-in flag from `M28.6` policy.
        opt_in_enabled: bool,
        /// True if USB device exposes a block storage interface.
        usb_is_block_device: bool,
        /// Dynamically discovered host-backing PCI BDFs (`rpool`, `agents`, `boot`).
        host_backing_bdfs: &'a [PciBdf],
        /// Explicit operator confirmation sentinel.
        sentinel: &'a str,
        /// True if target belongs to host `rpool` or `agents`.
        is_rpool_or_agents_member: bool,
        /// True if any partition on the target is currently mounted.
        has_mounted_partitions: bool,
    },
}

/// Validated, immutable provisioning plan containing zero hardcoded drive serials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProvisionPlan {
    /// Validated target mode.
    pub mode: TargetMode,
    /// Target pool name (`l1agents`).
    pub pool_name: &'static str,
    /// Encrypted root dataset (`l1agents/elysian`).
    pub root_dataset: &'static str,
    /// Sector alignment shift (`12..=16`).
    pub ashift: u8,
    /// OpenZFS native encryption cipher.
    pub encryption_cipher: &'static str,
    /// OpenZFS key format.
    pub key_format: &'static str,
    /// Required encrypted child datasets (`work`, `cache`, `build`, `forge`, `vms`, `ci`, `audit`).
    pub children: [DatasetSpec; 7],
}

/// Constant-time ASCII byte equality check for sentinel verification.
#[must_use]
pub fn ct_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff: u8 = 0;
    let mut i = 0;
    while i < ab.len() {
        diff |= ab[i] ^ bb[i];
        i += 1;
    }
    diff == 0
}

/// Validates a virtual NVMe image path and size under `/agents/elysian/vms/`.
pub fn validate_virtual_nvme_image(
    image_path: &str,
    size_bytes: u64,
) -> Result<(), ProvisionError> {
    if !(MIN_VIRTUAL_IMAGE_BYTES..=MAX_VIRTUAL_IMAGE_BYTES).contains(&size_bytes)
        || (size_bytes & SECTOR_4K_MASK) != 0
    {
        return Err(ProvisionError::InvalidVirtualImageSize);
    }
    let rest = image_path
        .strip_prefix(VM_DISK_DIR_PREFIX)
        .ok_or(ProvisionError::InvalidVirtualImagePath)?;
    if rest.is_empty() || rest.ends_with('/') || rest.contains("//") {
        return Err(ProvisionError::InvalidVirtualImagePath);
    }
    for b in rest.bytes() {
        if b < 0x20 || b == 0x7f || b == b'\\' {
            return Err(ProvisionError::InvalidVirtualImagePath);
        }
    }
    for seg in rest.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.eq_ignore_ascii_case(".zfs") {
            return Err(ProvisionError::InvalidVirtualImagePath);
        }
    }
    Ok(())
}

/// Validates a real `0bda:9210` RTL9210 provisioning target by composing
/// `elysian-cutover-gate` (`M28.6`) and enforcing pool-member, mount, and
/// explicit sentinel checks.
#[allow(clippy::too_many_arguments)]
pub fn validate_real_0bda_9210_target(
    id: PciId,
    bdf: Option<PciBdf>,
    backing: StorageBackingRole,
    opt_in_enabled: bool,
    usb_is_block_device: bool,
    host_backing_bdfs: &[PciBdf],
    sentinel: &str,
    is_rpool_or_agents_member: bool,
    has_mounted_partitions: bool,
) -> Result<(), ProvisionError> {
    evaluate_host_storage_denylist(
        id,
        backing,
        DeviceClass::UsbStorageBridge,
        usb_is_block_device,
        bdf,
        host_backing_bdfs,
    )
    .map_err(ProvisionError::CutoverPolicyDenied)?;

    if !id.matches(OPTIN_RTL9210_VENDOR, OPTIN_RTL9210_DEVICE) {
        return Err(ProvisionError::UnexpectedRealDeviceId);
    }

    let candidate = PassthroughCandidate {
        id,
        bdf,
        bus: BusTransport::Usb,
        class: DeviceClass::UsbStorageBridge,
        backing,
        iommu_group: None,
        group_members_denied: false,
        opt_in_enabled,
        usb_is_block_device,
        has_restore_trap: false,
        mmio_probe_u32: None,
        l0_host_range: None,
        l1_range: None,
        l2_range: None,
        l2_dma_mapping: None,
    };
    evaluate_passthrough_candidate(&candidate, host_backing_bdfs)
        .map_err(ProvisionError::CutoverPolicyDenied)?;

    if is_rpool_or_agents_member {
        return Err(ProvisionError::TargetIsHostPoolMember);
    }
    if has_mounted_partitions {
        return Err(ProvisionError::TargetHasMountedPartitions);
    }
    if !ct_eq_str(sentinel, PROVISION_SENTINEL) {
        return Err(ProvisionError::MissingOrBadSentinel);
    }
    Ok(())
}

/// Validates target, pool settings, and encryption keylocation before returning
/// an immutable [`ProvisionPlan`].
pub fn build_provision_plan(
    target: ProvisionTarget<'_>,
    pool_name: &str,
    ashift: u8,
    encrypted: bool,
    keylocation: &str,
) -> Result<ProvisionPlan, ProvisionError> {
    if pool_name != L1_POOL_NAME || !validate_pool_config(pool_name, ashift, encrypted, keylocation)
    {
        return Err(ProvisionError::InvalidPoolConfig);
    }
    let mode = match target {
        ProvisionTarget::VirtualNvmeImage {
            image_path,
            size_bytes,
        } => {
            validate_virtual_nvme_image(image_path, size_bytes)?;
            TargetMode::VirtualNvmeImage
        }
        ProvisionTarget::RealUsbNvme0bda9210 {
            id,
            bdf,
            backing,
            opt_in_enabled,
            usb_is_block_device,
            host_backing_bdfs,
            sentinel,
            is_rpool_or_agents_member,
            has_mounted_partitions,
        } => {
            validate_real_0bda_9210_target(
                id,
                bdf,
                backing,
                opt_in_enabled,
                usb_is_block_device,
                host_backing_bdfs,
                sentinel,
                is_rpool_or_agents_member,
                has_mounted_partitions,
            )?;
            TargetMode::RealUsbNvme0bda9210
        }
    };
    let _ = L1_ASHIFT;
    Ok(ProvisionPlan {
        mode,
        pool_name: L1_POOL_NAME,
        root_dataset: L1_ROOT_DATASET,
        ashift,
        encryption_cipher: DEFAULT_ENCRYPTION_CIPHER,
        key_format: DEFAULT_KEY_FORMAT,
        children: L1_CHILD_SPECS,
    })
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use elysian_cutover_gate::{
        DENY_SAMSUNG_980_PRO_DEVICE, DENY_SAMSUNG_980_PRO_VENDOR, DENY_SAMSUNG_990_PRO_DEVICE,
        DENY_SAMSUNG_990_PRO_VENDOR,
    };

    #[test]
    fn virtual_nvme_image_confinement_and_alignment() {
        let plan = build_provision_plan(
            ProvisionTarget::VirtualNvmeImage {
                image_path: "/agents/elysian/vms/l1-nvme-test.raw",
                size_bytes: 1024 * 1024 * 1024,
            },
            L1_POOL_NAME,
            L1_ASHIFT,
            true,
            "file:///run/keys/l1agents.key",
        )
        .unwrap();
        assert_eq!(plan.mode, TargetMode::VirtualNvmeImage);
        assert_eq!(plan.children.len(), 7);

        for bad_path in [
            "/tmp/l1.raw",
            "/dev/sdd",
            "/agents/elysian/vms-evil/l1.raw",
            "/agents/elysian/vms/../host/l1.raw",
            "/agents/elysian/vms/.zfs/snapshot/a.raw",
            "/agents/elysian/vms/l1.raw/",
            "/agents/elysian/vms/bad\n.raw",
            "/agents/elysian/vms/bad\\path.raw",
        ] {
            assert_eq!(
                validate_virtual_nvme_image(bad_path, MIN_VIRTUAL_IMAGE_BYTES),
                Err(ProvisionError::InvalidVirtualImagePath),
                "path should fail: {bad_path}"
            );
        }

        assert_eq!(
            validate_virtual_nvme_image("/agents/elysian/vms/small.raw", 4096),
            Err(ProvisionError::InvalidVirtualImageSize)
        );
        assert_eq!(
            validate_virtual_nvme_image(
                "/agents/elysian/vms/unaligned.raw",
                MIN_VIRTUAL_IMAGE_BYTES + 1
            ),
            Err(ProvisionError::InvalidVirtualImageSize)
        );
    }

    #[test]
    fn real_0bda_9210_composes_m28_6_denylist_and_sentinel() {
        let rtl = PciId::new(OPTIN_RTL9210_VENDOR, OPTIN_RTL9210_DEVICE);
        let plan = build_provision_plan(
            ProvisionTarget::RealUsbNvme0bda9210 {
                id: rtl,
                bdf: None,
                backing: StorageBackingRole::None,
                opt_in_enabled: true,
                usb_is_block_device: true,
                host_backing_bdfs: &[],
                sentinel: PROVISION_SENTINEL,
                is_rpool_or_agents_member: false,
                has_mounted_partitions: false,
            },
            L1_POOL_NAME,
            L1_ASHIFT,
            true,
            "prompt",
        )
        .unwrap();
        assert_eq!(plan.mode, TargetMode::RealUsbNvme0bda9210);

        for (v, d) in [
            (DENY_SAMSUNG_980_PRO_VENDOR, DENY_SAMSUNG_980_PRO_DEVICE),
            (DENY_SAMSUNG_990_PRO_VENDOR, DENY_SAMSUNG_990_PRO_DEVICE),
        ] {
            assert_eq!(
                validate_real_0bda_9210_target(
                    PciId::new(v, d),
                    None,
                    StorageBackingRole::None,
                    true,
                    true,
                    &[],
                    PROVISION_SENTINEL,
                    false,
                    false,
                ),
                Err(ProvisionError::CutoverPolicyDenied(
                    PolicyError::DeniedHostStorageVidPid
                ))
            );
        }

        assert_eq!(
            validate_real_0bda_9210_target(
                PciId::new(0x1235, 0x821a),
                None,
                StorageBackingRole::None,
                true,
                false,
                &[],
                PROVISION_SENTINEL,
                false,
                false,
            ),
            Err(ProvisionError::UnexpectedRealDeviceId)
        );
        assert_eq!(
            validate_real_0bda_9210_target(
                rtl,
                None,
                StorageBackingRole::Agents,
                true,
                true,
                &[],
                PROVISION_SENTINEL,
                false,
                false,
            ),
            Err(ProvisionError::CutoverPolicyDenied(
                PolicyError::DeniedProtectedUsbBlockDevice
            ))
        );
        assert_eq!(
            validate_real_0bda_9210_target(
                rtl,
                None,
                StorageBackingRole::None,
                true,
                true,
                &[],
                "WRONG-SENTINEL",
                false,
                false,
            ),
            Err(ProvisionError::MissingOrBadSentinel)
        );
        assert_eq!(
            validate_real_0bda_9210_target(
                rtl,
                None,
                StorageBackingRole::None,
                true,
                true,
                &[],
                PROVISION_SENTINEL,
                true,
                false,
            ),
            Err(ProvisionError::TargetIsHostPoolMember)
        );
        assert_eq!(
            validate_real_0bda_9210_target(
                rtl,
                None,
                StorageBackingRole::None,
                true,
                true,
                &[],
                PROVISION_SENTINEL,
                false,
                true,
            ),
            Err(ProvisionError::TargetHasMountedPartitions)
        );
    }
}
