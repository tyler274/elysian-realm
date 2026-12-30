//! Fail-closed host-storage denylist and opt-in passthrough allowlist policy
//! (`DAB-1480`, `M28.6`).
//!
//! Composes [`elysian_nested_virt_oracle::check_nested_mmio_read_u32`] and
//! [`elysian_nested_virt_oracle::check_l1_l2_dma_isolation`] when MMIO probes
//! or physical DMA ranges are attached to a candidate.

use elysian_nested_virt_oracle::{
    OracleError, PhysRange, check_l1_l2_dma_isolation, check_nested_mmio_read_u32,
};

/// Denylisted host-storage PCI vendor ID for Samsung 980 PRO (`144d:a80a`).
pub const DENY_SAMSUNG_980_PRO_VENDOR: u16 = 0x144d;
/// Denylisted host-storage PCI device ID for Samsung 980 PRO (`144d:a80a`).
pub const DENY_SAMSUNG_980_PRO_DEVICE: u16 = 0xa80a;

/// Denylisted host-storage PCI vendor ID for Samsung 990 PRO (`144d:a80c`).
pub const DENY_SAMSUNG_990_PRO_VENDOR: u16 = 0x144d;
/// Denylisted host-storage PCI device ID for Samsung 990 PRO (`144d:a80c`).
pub const DENY_SAMSUNG_990_PRO_DEVICE: u16 = 0xa80c;

/// Opt-in Cyrene USB3 Realtek RTL9210 NVMe bridge vendor ID (`0bda:9210`).
pub const OPTIN_RTL9210_VENDOR: u16 = 0x0bda;
/// Opt-in Cyrene USB3 Realtek RTL9210 NVMe bridge product ID (`0bda:9210`).
pub const OPTIN_RTL9210_DEVICE: u16 = 0x9210;

/// Opt-in Cyrene Focusrite Scarlett 4i4 Gen 4 USB audio vendor ID (`1235:821a`).
pub const OPTIN_SCARLETT_VENDOR: u16 = 0x1235;
/// Opt-in Cyrene Focusrite Scarlett 4i4 Gen 4 USB audio product ID (`1235:821a`).
pub const OPTIN_SCARLETT_DEVICE: u16 = 0x821a;

/// Opt-in Cyrene secondary USB audio DAC vendor ID (`2972:0047`).
pub const OPTIN_USB_AUDIO_ALT_VENDOR: u16 = 0x2972;
/// Opt-in Cyrene secondary USB audio DAC product ID (`2972:0047`).
pub const OPTIN_USB_AUDIO_ALT_DEVICE: u16 = 0x0047;

/// Opt-in Cyrene EMEET SmartCam C960 webcam vendor ID (`328f:00e2`).
pub const OPTIN_WEBCAM_VENDOR: u16 = 0x328f;
/// Opt-in Cyrene EMEET SmartCam C960 webcam product ID (`328f:00e2`).
pub const OPTIN_WEBCAM_DEVICE: u16 = 0x00e2;

/// Opt-in Cyrene CyberPower UPS USB HID vendor ID (`0764:0601`).
pub const OPTIN_UPS_VENDOR: u16 = 0x0764;
/// Opt-in Cyrene CyberPower UPS USB HID product ID (`0764:0601`).
pub const OPTIN_UPS_DEVICE: u16 = 0x0601;

/// Opt-in Cyrene MediaTek Wi-Fi/BT USB vendor ID (`0e8d:0717`).
pub const OPTIN_WIFI_BT_VENDOR: u16 = 0x0e8d;
/// Opt-in Cyrene MediaTek Wi-Fi/BT USB product ID (`0e8d:0717`).
pub const OPTIN_WIFI_BT_DEVICE: u16 = 0x0717;

/// Opt-in Cyrene HID pointing device vendor ID (`093a:2533`).
pub const OPTIN_HID_MOUSE_VENDOR: u16 = 0x093a;
/// Opt-in Cyrene HID pointing device product ID (`093a:2533`).
pub const OPTIN_HID_MOUSE_DEVICE: u16 = 0x2533;

/// Opt-in Cyrene HID keyboard device vendor ID (`3434:0b60`).
pub const OPTIN_HID_KBD_VENDOR: u16 = 0x3434;
/// Opt-in Cyrene HID keyboard device product ID (`3434:0b60`).
pub const OPTIN_HID_KBD_DEVICE: u16 = 0x0b60;

/// Opt-in Cyrene NVIDIA GeForce RTX 4090 GPU vendor ID (`10de:2684`).
pub const OPTIN_RTX4090_VENDOR: u16 = 0x10de;
/// Opt-in Cyrene NVIDIA GeForce RTX 4090 GPU device ID (`10de:2684`).
pub const OPTIN_RTX4090_DEVICE: u16 = 0x2684;

/// Opt-in Cyrene NVIDIA GeForce RTX 4090 HDMI/DP audio vendor ID (`10de:22ba`).
pub const OPTIN_RTX4090_AUDIO_VENDOR: u16 = 0x10de;
/// Opt-in Cyrene NVIDIA GeForce RTX 4090 HDMI/DP audio device ID (`10de:22ba`).
pub const OPTIN_RTX4090_AUDIO_DEVICE: u16 = 0x22ba;

/// Maximum valid PCI device number within a bus (`0..=31`).
pub const MAX_PCI_DEVICE: u8 = 31;
/// Maximum valid PCI function number within a device (`0..=7`).
pub const MAX_PCI_FUNCTION: u8 = 7;

/// Vendor/device (PCI) or vendor/product (USB) identifier pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciId {
    /// 16-bit vendor identifier.
    pub vendor: u16,
    /// 16-bit device or product identifier.
    pub device: u16,
}

impl PciId {
    /// Constructs a new identifier pair.
    #[inline]
    #[must_use]
    pub const fn new(vendor: u16, device: u16) -> Self {
        Self { vendor, device }
    }

    /// Returns `true` iff this identifier matches `(vendor, device)`.
    #[inline]
    #[must_use]
    pub const fn matches(self, vendor: u16, device: u16) -> bool {
        self.vendor == vendor && self.device == device
    }
}

/// Validated PCI Bus:Device.Function address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciBdf {
    /// 16-bit PCI segment/domain.
    pub domain: u16,
    /// 8-bit PCI bus number.
    pub bus: u8,
    /// 5-bit PCI device/slot number (`0..=31`).
    pub device: u8,
    /// 3-bit PCI function number (`0..=7`).
    pub function: u8,
}

impl PciBdf {
    /// Constructs a validated PCI BDF address, rejecting out-of-range slot or function numbers.
    #[inline]
    pub const fn new(domain: u16, bus: u8, device: u8, function: u8) -> Result<Self, PolicyError> {
        if device > MAX_PCI_DEVICE || function > MAX_PCI_FUNCTION {
            return Err(PolicyError::InvalidBdf);
        }
        Ok(Self {
            domain,
            bus,
            device,
            function,
        })
    }

    /// Returns `true` iff `self` and `other` refer to functions on the same PCI slot.
    #[inline]
    #[must_use]
    pub const fn same_slot(self, other: Self) -> bool {
        self.domain == other.domain && self.bus == other.bus && self.device == other.device
    }

    /// Returns `true` iff `self.device <= 31 && self.function <= 7`.
    #[inline]
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.device <= MAX_PCI_DEVICE && self.function <= MAX_PCI_FUNCTION
    }
}

/// Bus transport for a passthrough candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BusTransport {
    /// PCI Express endpoint (requires IOMMU group isolation).
    Pcie,
    /// USB device or bridge.
    Usb,
    /// SoC platform MMIO device.
    Platform,
}

/// Protected host storage pool association for a device or bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageBackingRole {
    /// Device does not back any protected host pool or boot partition.
    None,
    /// Device backs host `rpool`.
    Rpool,
    /// Device backs host `agents` pool.
    Agents,
    /// Device backs host EFI/boot partition.
    Boot,
    /// Device backs host recovery partition.
    Recovery,
}

impl StorageBackingRole {
    /// Returns `true` iff this role marks protected host storage that must never be passed through.
    #[inline]
    #[must_use]
    pub const fn is_protected_host_storage(self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Functional class of a passthrough candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceClass {
    /// Internal host storage controller (NVMe / SATA / AHCI).
    HostStorage,
    /// External USB-to-NVMe/SATA bridge (for example RTL9210 `0bda:9210`).
    UsbStorageBridge,
    /// USB Audio Class device.
    UsbAudio,
    /// UVC webcam device.
    Webcam,
    /// Uninterruptible power supply HID monitor.
    Ups,
    /// Wireless LAN / Bluetooth combo adapter.
    WifiBt,
    /// Human interface device (mouse / keyboard).
    Hid,
    /// Discrete GPU video function.
    DiscreteGpu,
    /// Discrete GPU HDMI/DP audio function.
    DiscreteGpuAudio,
    /// Any other unclassified device.
    Other,
}

/// Complete policy evaluation input for a single passthrough candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PassthroughCandidate {
    /// Vendor/device (or vendor/product) identifier pair.
    pub id: PciId,
    /// PCI BDF when attached via PCIe (or host-controller BDF when relevant).
    pub bdf: Option<PciBdf>,
    /// Physical bus transport.
    pub bus: BusTransport,
    /// Functional device class.
    pub class: DeviceClass,
    /// Host storage pool backing role.
    pub backing: StorageBackingRole,
    /// Host IOMMU group identifier (mandatory for PCIe passthrough).
    pub iommu_group: Option<u16>,
    /// True if any sibling in the same IOMMU group is denylisted.
    pub group_members_denied: bool,
    /// Explicit operator opt-in flag (defaults to false / deny).
    pub opt_in_enabled: bool,
    /// True if a USB device exposes a block storage interface.
    pub usb_is_block_device: bool,
    /// True if a verified safe host restore trap is armed for GPU VFIO rollback.
    pub has_restore_trap: bool,
    /// Optional 32-bit MMIO probe word to screen for bus-fault poison.
    pub mmio_probe_u32: Option<u32>,
    /// Optional `L0` host physical memory range for nested DMA isolation checks.
    pub l0_host_range: Option<PhysRange>,
    /// Optional `L1` guest physical memory range for nested DMA isolation checks.
    pub l1_range: Option<PhysRange>,
    /// Optional `L2` nested guest physical memory range for nested DMA isolation checks.
    pub l2_range: Option<PhysRange>,
    /// Optional `L2` DMA mapping range for nested DMA isolation checks.
    pub l2_dma_mapping: Option<PhysRange>,
}

/// Fail-closed policy denial reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    /// Matches a permanently denylisted host-storage VID/DID (`144d:a80a`, `144d:a80c`).
    DeniedHostStorageVidPid,
    /// Backs a protected host storage role (`rpool`, `agents`, `boot`, `recovery`).
    DeniedProtectedBackingRole,
    /// Device class is unconditionally protected host storage.
    DeniedHostStorageClass,
    /// Candidate PCI BDF matches a dynamically discovered host-backing BDF.
    DeniedBackingBdfMatch,
    /// USB block device backs protected host storage.
    DeniedProtectedUsbBlockDevice,
    /// IOMMU group contains at least one denylisted device.
    DeniedIommuGroupContaminated,
    /// PCI BDF has an out-of-range device or function number.
    InvalidBdf,
    /// PCIe passthrough candidate has no assigned IOMMU group.
    MissingIommuGroup,
    /// Candidate is not explicitly opted in.
    NotOptedIn,
    /// Candidate VID/DID is outside the explicit opt-in allowlist.
    NotAllowlistedOptIn,
    /// GPU VFIO candidate lacks a safe restore trap.
    MissingGpuRestoreTrap,
    /// RTX 4090 video and audio functions are not cleanly paired.
    GpuPairMismatch,
    /// Nested MMIO probe returned bus-fault poison (`0xFFFF_FFFF`).
    NestedMmioPoison,
    /// Nested `L0`/`L1`/`L2` DMA isolation check failed.
    NestedDmaIsolation(OracleError),
}

/// Returns `true` iff `id` is permanently denylisted host storage (`144d:a80a` or `144d:a80c`).
#[inline]
#[must_use]
pub const fn is_denied_host_storage_id(id: PciId) -> bool {
    id.matches(DENY_SAMSUNG_980_PRO_VENDOR, DENY_SAMSUNG_980_PRO_DEVICE)
        || id.matches(DENY_SAMSUNG_990_PRO_VENDOR, DENY_SAMSUNG_990_PRO_DEVICE)
}

/// Returns `true` iff `id` is one of the opt-in Cyrene GPU VFIO functions (`10de:2684`, `10de:22ba`).
#[inline]
#[must_use]
pub const fn is_gpu_vfio_id(id: PciId) -> bool {
    id.matches(OPTIN_RTX4090_VENDOR, OPTIN_RTX4090_DEVICE)
        || id.matches(OPTIN_RTX4090_AUDIO_VENDOR, OPTIN_RTX4090_AUDIO_DEVICE)
}

/// Returns `true` iff `id` is in the explicit opt-in Cyrene passthrough allowlist
/// and never in the host-storage denylist.
#[inline]
#[must_use]
pub const fn is_allowlisted_optin_id(id: PciId) -> bool {
    if is_denied_host_storage_id(id) {
        return false;
    }
    id.matches(OPTIN_RTL9210_VENDOR, OPTIN_RTL9210_DEVICE)
        || id.matches(OPTIN_SCARLETT_VENDOR, OPTIN_SCARLETT_DEVICE)
        || id.matches(OPTIN_USB_AUDIO_ALT_VENDOR, OPTIN_USB_AUDIO_ALT_DEVICE)
        || id.matches(OPTIN_WEBCAM_VENDOR, OPTIN_WEBCAM_DEVICE)
        || id.matches(OPTIN_UPS_VENDOR, OPTIN_UPS_DEVICE)
        || id.matches(OPTIN_WIFI_BT_VENDOR, OPTIN_WIFI_BT_DEVICE)
        || id.matches(OPTIN_HID_MOUSE_VENDOR, OPTIN_HID_MOUSE_DEVICE)
        || id.matches(OPTIN_HID_KBD_VENDOR, OPTIN_HID_KBD_DEVICE)
        || is_gpu_vfio_id(id)
}

/// Evaluates the fail-closed host-storage denylist against static VID/DID,
/// protected backing roles, device class, USB block status, and dynamically
/// discovered host-backing PCI BDFs.
pub fn evaluate_host_storage_denylist(
    id: PciId,
    backing: StorageBackingRole,
    class: DeviceClass,
    usb_is_block_device: bool,
    candidate_bdf: Option<PciBdf>,
    host_backing_bdfs: &[PciBdf],
) -> Result<(), PolicyError> {
    if let Some(bdf) = candidate_bdf
        && !bdf.is_valid()
    {
        return Err(PolicyError::InvalidBdf);
    }
    if is_denied_host_storage_id(id) {
        return Err(PolicyError::DeniedHostStorageVidPid);
    }
    if backing.is_protected_host_storage() {
        if usb_is_block_device {
            return Err(PolicyError::DeniedProtectedUsbBlockDevice);
        }
        return Err(PolicyError::DeniedProtectedBackingRole);
    }
    if class == DeviceClass::HostStorage {
        return Err(PolicyError::DeniedHostStorageClass);
    }
    if let Some(bdf) = candidate_bdf {
        let mut i = 0;
        while i < host_backing_bdfs.len() {
            if host_backing_bdfs[i] == bdf {
                return Err(PolicyError::DeniedBackingBdfMatch);
            }
            i += 1;
        }
    }
    Ok(())
}

/// Evaluates a single passthrough candidate against the complete fail-closed policy.
pub fn evaluate_passthrough_candidate(
    candidate: &PassthroughCandidate,
    host_backing_bdfs: &[PciBdf],
) -> Result<(), PolicyError> {
    evaluate_host_storage_denylist(
        candidate.id,
        candidate.backing,
        candidate.class,
        candidate.usb_is_block_device,
        candidate.bdf,
        host_backing_bdfs,
    )?;

    if candidate.group_members_denied {
        return Err(PolicyError::DeniedIommuGroupContaminated);
    }
    if !candidate.opt_in_enabled {
        return Err(PolicyError::NotOptedIn);
    }
    if !is_allowlisted_optin_id(candidate.id) {
        return Err(PolicyError::NotAllowlistedOptIn);
    }
    if candidate.bus == BusTransport::Pcie && candidate.iommu_group.is_none() {
        return Err(PolicyError::MissingIommuGroup);
    }
    if (is_gpu_vfio_id(candidate.id)
        || matches!(
            candidate.class,
            DeviceClass::DiscreteGpu | DeviceClass::DiscreteGpuAudio
        ))
        && !candidate.has_restore_trap
    {
        return Err(PolicyError::MissingGpuRestoreTrap);
    }
    if let Some(probe) = candidate.mmio_probe_u32
        && check_nested_mmio_read_u32(probe).is_err()
    {
        return Err(PolicyError::NestedMmioPoison);
    }
    if let (Some(l0), Some(l1), Some(l2), Some(dma)) = (
        candidate.l0_host_range,
        candidate.l1_range,
        candidate.l2_range,
        candidate.l2_dma_mapping,
    ) {
        check_l1_l2_dma_isolation(l0, l1, l2, dma).map_err(PolicyError::NestedDmaIsolation)?;
    }

    Ok(())
}

/// Validates paired RTX 4090 GPU (`10de:2684`) and HDMI/DP audio (`10de:22ba`)
/// VFIO passthrough candidates as an atomic unit with mandatory restore traps.
pub fn evaluate_gpu_vfio_pair(
    gpu: &PassthroughCandidate,
    audio: &PassthroughCandidate,
    host_backing_bdfs: &[PciBdf],
) -> Result<(), PolicyError> {
    if !gpu.id.matches(OPTIN_RTX4090_VENDOR, OPTIN_RTX4090_DEVICE)
        || !audio
            .id
            .matches(OPTIN_RTX4090_AUDIO_VENDOR, OPTIN_RTX4090_AUDIO_DEVICE)
    {
        return Err(PolicyError::GpuPairMismatch);
    }
    evaluate_passthrough_candidate(gpu, host_backing_bdfs)?;
    evaluate_passthrough_candidate(audio, host_backing_bdfs)?;

    if gpu.iommu_group != audio.iommu_group {
        return Err(PolicyError::GpuPairMismatch);
    }
    match (gpu.bdf, audio.bdf) {
        (Some(gb), Some(ab)) if gb.same_slot(ab) && gb.function == 0 && ab.function == 1 => Ok(()),
        _ => Err(PolicyError::GpuPairMismatch),
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    fn base_usb(id: PciId, class: DeviceClass) -> PassthroughCandidate {
        PassthroughCandidate {
            id,
            bdf: None,
            bus: BusTransport::Usb,
            class,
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
        }
    }

    #[test]
    fn denylist_blocks_samsung_nvme_and_protected_backing_roles() {
        let nvme980 = PciId::new(DENY_SAMSUNG_980_PRO_VENDOR, DENY_SAMSUNG_980_PRO_DEVICE);
        let nvme990 = PciId::new(DENY_SAMSUNG_990_PRO_VENDOR, DENY_SAMSUNG_990_PRO_DEVICE);
        assert!(is_denied_host_storage_id(nvme980));
        assert!(is_denied_host_storage_id(nvme990));
        assert!(!is_allowlisted_optin_id(nvme980));
        assert!(!is_allowlisted_optin_id(nvme990));

        let mut cand = base_usb(nvme980, DeviceClass::Other);
        assert_eq!(
            evaluate_passthrough_candidate(&cand, &[]),
            Err(PolicyError::DeniedHostStorageVidPid)
        );
        cand.id = nvme990;
        assert_eq!(
            evaluate_passthrough_candidate(&cand, &[]),
            Err(PolicyError::DeniedHostStorageVidPid)
        );

        let host_bdf = PciBdf::new(0, 0x02, 0x00, 0).unwrap();
        let rtl = PciId::new(OPTIN_RTL9210_VENDOR, OPTIN_RTL9210_DEVICE);
        let mut usb_blk = base_usb(rtl, DeviceClass::UsbStorageBridge);
        usb_blk.usb_is_block_device = true;
        assert_eq!(evaluate_passthrough_candidate(&usb_blk, &[]), Ok(()));

        for role in [
            StorageBackingRole::Rpool,
            StorageBackingRole::Agents,
            StorageBackingRole::Boot,
            StorageBackingRole::Recovery,
        ] {
            usb_blk.backing = role;
            assert_eq!(
                evaluate_passthrough_candidate(&usb_blk, &[]),
                Err(PolicyError::DeniedProtectedUsbBlockDevice)
            );
        }

        usb_blk.backing = StorageBackingRole::None;
        usb_blk.usb_is_block_device = false;
        usb_blk.bdf = Some(host_bdf);
        assert_eq!(
            evaluate_passthrough_candidate(&usb_blk, &[host_bdf]),
            Err(PolicyError::DeniedBackingBdfMatch)
        );
    }

    #[test]
    fn opt_in_allowlist_and_default_deny() {
        let allowed = [
            (
                PciId::new(OPTIN_RTL9210_VENDOR, OPTIN_RTL9210_DEVICE),
                DeviceClass::UsbStorageBridge,
            ),
            (
                PciId::new(OPTIN_SCARLETT_VENDOR, OPTIN_SCARLETT_DEVICE),
                DeviceClass::UsbAudio,
            ),
            (
                PciId::new(OPTIN_USB_AUDIO_ALT_VENDOR, OPTIN_USB_AUDIO_ALT_DEVICE),
                DeviceClass::UsbAudio,
            ),
            (
                PciId::new(OPTIN_WEBCAM_VENDOR, OPTIN_WEBCAM_DEVICE),
                DeviceClass::Webcam,
            ),
            (
                PciId::new(OPTIN_UPS_VENDOR, OPTIN_UPS_DEVICE),
                DeviceClass::Ups,
            ),
            (
                PciId::new(OPTIN_WIFI_BT_VENDOR, OPTIN_WIFI_BT_DEVICE),
                DeviceClass::WifiBt,
            ),
            (
                PciId::new(OPTIN_HID_MOUSE_VENDOR, OPTIN_HID_MOUSE_DEVICE),
                DeviceClass::Hid,
            ),
            (
                PciId::new(OPTIN_HID_KBD_VENDOR, OPTIN_HID_KBD_DEVICE),
                DeviceClass::Hid,
            ),
        ];

        for (id, class) in allowed {
            let mut cand = base_usb(id, class);
            assert_eq!(evaluate_passthrough_candidate(&cand, &[]), Ok(()));
            cand.opt_in_enabled = false;
            assert_eq!(
                evaluate_passthrough_candidate(&cand, &[]),
                Err(PolicyError::NotOptedIn)
            );
        }

        let unknown = base_usb(PciId::new(0xdead, 0xbeef), DeviceClass::Other);
        assert_eq!(
            evaluate_passthrough_candidate(&unknown, &[]),
            Err(PolicyError::NotAllowlistedOptIn)
        );
    }

    #[test]
    fn rtx4090_pair_requires_restore_trap_iommu_and_dma_isolation() {
        let gpu_bdf = PciBdf::new(0, 0x01, 0x00, 0).unwrap();
        let aud_bdf = PciBdf::new(0, 0x01, 0x00, 1).unwrap();
        let l0 = PhysRange::from_start_len(0x0010_0000, 0x0010_0000).unwrap();
        let l1 = PhysRange::from_start_len(0x0100_0000, 0x0010_0000).unwrap();
        let l2 = PhysRange::from_start_len(0x0200_0000, 0x0010_0000).unwrap();
        let dma = PhysRange::from_start_len(0x0201_0000, 0x0000_4000).unwrap();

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
            has_restore_trap: true,
            mmio_probe_u32: Some(0x10de_2684),
            l0_host_range: Some(l0),
            l1_range: Some(l1),
            l2_range: Some(l2),
            l2_dma_mapping: Some(dma),
        };
        let mut aud = gpu;
        aud.id = PciId::new(OPTIN_RTX4090_AUDIO_VENDOR, OPTIN_RTX4090_AUDIO_DEVICE);
        aud.bdf = Some(aud_bdf);
        aud.class = DeviceClass::DiscreteGpuAudio;
        aud.mmio_probe_u32 = Some(0x10de_22ba);

        assert_eq!(evaluate_gpu_vfio_pair(&gpu, &aud, &[]), Ok(()));

        gpu.has_restore_trap = false;
        assert_eq!(
            evaluate_gpu_vfio_pair(&gpu, &aud, &[]),
            Err(PolicyError::MissingGpuRestoreTrap)
        );
        gpu.has_restore_trap = true;

        gpu.mmio_probe_u32 = Some(0xFFFF_FFFF);
        assert_eq!(
            evaluate_gpu_vfio_pair(&gpu, &aud, &[]),
            Err(PolicyError::NestedMmioPoison)
        );
        gpu.mmio_probe_u32 = Some(0x10de_2684);

        gpu.l2_dma_mapping = Some(l1);
        assert_eq!(
            evaluate_gpu_vfio_pair(&gpu, &aud, &[]),
            Err(PolicyError::NestedDmaIsolation(OracleError::DmaOutOfBounds))
        );
        gpu.l2_dma_mapping = Some(dma);

        aud.iommu_group = Some(16);
        assert_eq!(
            evaluate_gpu_vfio_pair(&gpu, &aud, &[]),
            Err(PolicyError::GpuPairMismatch)
        );
        aud.iommu_group = Some(15);

        gpu.group_members_denied = true;
        assert_eq!(
            evaluate_gpu_vfio_pair(&gpu, &aud, &[]),
            Err(PolicyError::DeniedIommuGroupContaminated)
        );
    }
}
