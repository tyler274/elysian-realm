//! Default-deny vGSP policy verifier covering GMMU PTE lowering, mediated PCI
//! display-class attachment, M28.6 storage denylist, and GSP-RM RPC filtering.

/// PCI base class code for mass storage controllers (unconditionally denied).
pub const PCI_CLASS_STORAGE: u8 = 0x01;
/// PCI base class code for display controllers (required for mediated GPU attach).
pub const PCI_CLASS_DISPLAY: u8 = 0x03;

/// PCI vendor ID for Samsung NVMe controllers (`144d`).
pub const SAMSUNG_VENDOR_ID: u16 = 0x144d;
/// Permanently denylisted PCI device ID for Samsung 980 PRO (`144d:a80a`).
pub const SAMSUNG_980_PRO_DEVICE_ID: u16 = 0xa80a;
/// Permanently denylisted PCI device ID for Samsung 990 PRO (`144d:a80c`).
pub const SAMSUNG_990_PRO_DEVICE_ID: u16 = 0xa80c;

/// PCI vendor ID for NVIDIA GeForce RTX 4090 (`10de`).
pub const RTX_4090_VENDOR_ID: u16 = 0x10de;
/// PCI device ID for NVIDIA GeForce RTX 4090 (`10de:2684`).
pub const RTX_4090_DEVICE_ID: u16 = 0x2684;
/// PCI device ID for paired RTX 4090 HDMI/DP audio (`10de:22ba`).
pub const RTX_4090_AUDIO_DEVICE_ID: u16 = 0x22ba;

/// GMMU PTE present bit.
pub const GMMU_PTE_PRESENT: u64 = 0x0000_0000_0000_0001_u64;
/// GMMU PTE writable bit (must not be set without [`GMMU_PTE_PRESENT`]).
pub const GMMU_PTE_WRITABLE: u64 = 0x0000_0000_0000_0002_u64;
/// GMMU PTE execute-disable bit.
pub const GMMU_PTE_EXEC_DISABLE: u64 = 0x0000_0000_0000_0004_u64;
/// GMMU PTE user-accessible bit.
pub const GMMU_PTE_USER: u64 = 0x0000_0000_0000_0008_u64;
/// Combined mask of valid GMMU PTE flag bits.
pub const GMMU_PTE_VALID_MASK: u64 = 0x0000_0000_0000_000F_u64;

/// Candidate PCI device metadata evaluated before mediated vGSP attachment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttachRequest<'a> {
    /// 16-bit PCI vendor ID.
    pub vendor: u16,
    /// 16-bit PCI device ID.
    pub device: u16,
    /// PCI base class code (must be [`PCI_CLASS_DISPLAY`]).
    pub base_class: u8,
    /// Assigned IOMMU group number (must be non-zero).
    pub iommu_group: u32,
    /// Optional backing ZFS pool checked against `rpool`.
    pub pool_name: Option<&'a str>,
    /// Optional backing mount path checked against `/boot`.
    pub mount_path: Option<&'a str>,
    /// Explicit operator opt-in for mediated GPU sharing.
    pub opt_in_mediated: bool,
    /// Confirms host-restore trap and FLR rollback are armed.
    pub host_restore_armed: bool,
}

/// Abstracted GSP-RM RPC command class evaluated by the default-deny allowlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcCommand {
    /// Tenant root RM object allocation.
    AllocRoot,
    /// Tenant GPU channel allocation.
    AllocChannel,
    /// Tenant context-share allocation.
    AllocCtxShare,
    /// Scoped VRAM mapping inside tenant quota.
    MapVram,
    /// Work submission to a tenant-owned channel.
    SubmitWork,
    /// Read-only slice quota query.
    QuerySliceInfo,
    /// Privileged VBIOS read or flash (always denied).
    VbiosFlash,
    /// Privileged I2C / display DDC tampering (always denied).
    I2cDdc,
    /// Privileged PMU clock / voltage override (always denied).
    PmuClockOverride,
    /// Privileged ECC / fuse register access (always denied).
    EccFuse,
    /// Raw host physical DMA / sysmem escape (always denied).
    RawSysmemEscape,
    /// Unrecognized opcode (default deny).
    Unknown(u32),
}

/// Reason a policy check failed closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    /// GMMU PTE contains unknown/reserved flag bits.
    UnknownPteBits,
    /// GMMU PTE sets `WRITABLE` without `PRESENT` (rejected per hardening audit).
    WritableWithoutPresent,
    /// Matches unconditionally denied host NVMe storage (`144d:a80a`/`144d:a80c`) or class `0x01`.
    DeniedHostStorage,
    /// Backing pool matches protected `rpool`.
    ProtectedPool,
    /// Backing mount matches protected `/boot`.
    ProtectedBootMount,
    /// Device ID is zero or wildcard (`0x0000` / `0xffff`).
    InvalidDeviceId,
    /// IOMMU group is zero (unisolated).
    InvalidIommuGroup,
    /// PCI base class is not [`PCI_CLASS_DISPLAY`] (no default allow for other classes).
    NotDisplayClass,
    /// Mediated GPU attach requires both `opt_in_mediated` and `host_restore_armed`.
    MediatedOptInRequired,
    /// GSP-RM RPC command is not in the default-deny allowlist.
    RpcCommandDenied,
}

/// Validates GMMU PTE lowering flags.
///
/// Rejects unknown flag bits and rejects `GMMU_PTE_WRITABLE` without
/// `GMMU_PTE_PRESENT` so no half-present writable mapping can be lowered.
pub const fn validate_gmmu_pte_flags(flags: u64) -> Result<(), PolicyError> {
    if (flags & !GMMU_PTE_VALID_MASK) != 0 {
        return Err(PolicyError::UnknownPteBits);
    }
    if (flags & GMMU_PTE_WRITABLE) != 0 && (flags & GMMU_PTE_PRESENT) == 0 {
        return Err(PolicyError::WritableWithoutPresent);
    }
    Ok(())
}

/// Returns `true` iff `vendor:device` matches unconditionally denied host NVMe.
#[must_use]
pub const fn is_denied_host_storage(vendor: u16, device: u16) -> bool {
    vendor == SAMSUNG_VENDOR_ID
        && (device == SAMSUNG_980_PRO_DEVICE_ID || device == SAMSUNG_990_PRO_DEVICE_ID)
}

/// Returns `true` iff `pool` equals or descends from `rpool` (case-insensitive).
#[must_use]
pub fn is_protected_pool(pool: &str) -> bool {
    let trimmed = pool.trim().trim_start_matches('/');
    let bytes = trimmed.as_bytes();
    if bytes.len() < 5 {
        return false;
    }
    let mut lower = [0u8; 5];
    let mut i = 0;
    while i < 5 {
        lower[i] = bytes[i].to_ascii_lowercase();
        i += 1;
    }
    if &lower != b"rpool" {
        return false;
    }
    bytes.len() == 5 || matches!(bytes[5], b'/' | b'@' | b':' | b' ')
}

/// Returns `true` iff `path` equals or resides beneath `/boot` (case-insensitive).
#[must_use]
pub fn is_protected_boot_mount(path: &str) -> bool {
    let bytes = path.trim().as_bytes();
    if bytes.len() < 5 || bytes[0] != b'/' {
        return false;
    }
    let mut lower = [0u8; 4];
    let mut i = 0;
    while i < 4 {
        lower[i] = bytes[i + 1].to_ascii_lowercase();
        i += 1;
    }
    if &lower != b"boot" {
        return false;
    }
    bytes.len() == 5 || bytes[5] == b'/'
}

/// Validates a mediated GPU attachment request.
///
/// Enforces M28.6 storage/pool/boot denials unconditionally and strictly
/// requires `base_class == PCI_CLASS_DISPLAY` (`0x03`) with both
/// `opt_in_mediated` and `host_restore_armed` enabled.
pub fn validate_mediated_gpu_attach(req: &AttachRequest<'_>) -> Result<(), PolicyError> {
    if is_denied_host_storage(req.vendor, req.device) || req.base_class == PCI_CLASS_STORAGE {
        return Err(PolicyError::DeniedHostStorage);
    }
    if let Some(pool) = req.pool_name
        && is_protected_pool(pool)
    {
        return Err(PolicyError::ProtectedPool);
    }
    if let Some(mount) = req.mount_path
        && is_protected_boot_mount(mount)
    {
        return Err(PolicyError::ProtectedBootMount);
    }
    if req.vendor == 0x0000 || req.vendor == 0xffff || req.device == 0x0000 || req.device == 0xffff
    {
        return Err(PolicyError::InvalidDeviceId);
    }
    if req.base_class != PCI_CLASS_DISPLAY {
        return Err(PolicyError::NotDisplayClass);
    }
    if req.iommu_group == 0 {
        return Err(PolicyError::InvalidIommuGroup);
    }
    if !(req.opt_in_mediated && req.host_restore_armed) {
        return Err(PolicyError::MediatedOptInRequired);
    }
    Ok(())
}

/// Validates the paired RTX 4090 GPU + HDMI/DP audio function tuple.
#[must_use]
pub const fn validate_paired_rtx_audio(
    gpu_vendor: u16,
    gpu_device: u16,
    audio_vendor: u16,
    audio_device: u16,
) -> bool {
    gpu_vendor == RTX_4090_VENDOR_ID
        && gpu_device == RTX_4090_DEVICE_ID
        && audio_vendor == RTX_4090_VENDOR_ID
        && audio_device == RTX_4090_AUDIO_DEVICE_ID
}

/// Default-deny GSP-RM RPC command allowlist verifier.
pub const fn validate_rpc_command(cmd: RpcCommand) -> Result<(), PolicyError> {
    match cmd {
        RpcCommand::AllocRoot
        | RpcCommand::AllocChannel
        | RpcCommand::AllocCtxShare
        | RpcCommand::MapVram
        | RpcCommand::SubmitWork
        | RpcCommand::QuerySliceInfo => Ok(()),
        RpcCommand::VbiosFlash
        | RpcCommand::I2cDdc
        | RpcCommand::PmuClockOverride
        | RpcCommand::EccFuse
        | RpcCommand::RawSysmemEscape
        | RpcCommand::Unknown(_) => Err(PolicyError::RpcCommandDenied),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_writable_without_present_and_unknown_bits() {
        assert_eq!(
            validate_gmmu_pte_flags(GMMU_PTE_WRITABLE),
            Err(PolicyError::WritableWithoutPresent)
        );
        assert_eq!(
            validate_gmmu_pte_flags(GMMU_PTE_WRITABLE | GMMU_PTE_USER),
            Err(PolicyError::WritableWithoutPresent)
        );
        assert_eq!(
            validate_gmmu_pte_flags(0x10),
            Err(PolicyError::UnknownPteBits)
        );
        assert_eq!(
            validate_gmmu_pte_flags(GMMU_PTE_PRESENT | GMMU_PTE_WRITABLE | GMMU_PTE_EXEC_DISABLE),
            Ok(())
        );
        assert_eq!(validate_gmmu_pte_flags(0), Ok(()));
    }

    #[test]
    fn enforces_display_class_m28_6_and_rtx_opt_in() {
        let valid_rtx = AttachRequest {
            vendor: RTX_4090_VENDOR_ID,
            device: RTX_4090_DEVICE_ID,
            base_class: PCI_CLASS_DISPLAY,
            iommu_group: 12,
            pool_name: None,
            mount_path: None,
            opt_in_mediated: true,
            host_restore_armed: true,
        };
        assert_eq!(validate_mediated_gpu_attach(&valid_rtx), Ok(()));

        let mut no_restore = valid_rtx;
        no_restore.host_restore_armed = false;
        assert_eq!(
            validate_mediated_gpu_attach(&no_restore),
            Err(PolicyError::MediatedOptInRequired)
        );

        let mut non_display = valid_rtx;
        non_display.base_class = 0x02; // network controller must NOT default-allow
        assert_eq!(
            validate_mediated_gpu_attach(&non_display),
            Err(PolicyError::NotDisplayClass)
        );

        let mut storage_class = valid_rtx;
        storage_class.base_class = PCI_CLASS_STORAGE;
        assert_eq!(
            validate_mediated_gpu_attach(&storage_class),
            Err(PolicyError::DeniedHostStorage)
        );

        let nvme = AttachRequest {
            vendor: SAMSUNG_VENDOR_ID,
            device: SAMSUNG_980_PRO_DEVICE_ID,
            base_class: PCI_CLASS_DISPLAY,
            ..valid_rtx
        };
        assert_eq!(
            validate_mediated_gpu_attach(&nvme),
            Err(PolicyError::DeniedHostStorage)
        );

        let rpool = AttachRequest {
            pool_name: Some("RPOOL/root"),
            ..valid_rtx
        };
        assert_eq!(
            validate_mediated_gpu_attach(&rpool),
            Err(PolicyError::ProtectedPool)
        );

        let boot = AttachRequest {
            mount_path: Some("/BOOT/efi"),
            ..valid_rtx
        };
        assert_eq!(
            validate_mediated_gpu_attach(&boot),
            Err(PolicyError::ProtectedBootMount)
        );
    }

    #[test]
    fn rpc_allowlist_is_default_deny() {
        for ok in [
            RpcCommand::AllocRoot,
            RpcCommand::AllocChannel,
            RpcCommand::AllocCtxShare,
            RpcCommand::MapVram,
            RpcCommand::SubmitWork,
            RpcCommand::QuerySliceInfo,
        ] {
            assert_eq!(validate_rpc_command(ok), Ok(()));
        }
        for bad in [
            RpcCommand::VbiosFlash,
            RpcCommand::I2cDdc,
            RpcCommand::PmuClockOverride,
            RpcCommand::EccFuse,
            RpcCommand::RawSysmemEscape,
            RpcCommand::Unknown(0xDEAD_BEEF),
        ] {
            assert_eq!(
                validate_rpc_command(bad),
                Err(PolicyError::RpcCommandDenied)
            );
        }
    }
}
