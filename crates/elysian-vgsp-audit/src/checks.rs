//! Adversarial audit checks for Milestone M40 (`99A`-`99D`).

/// Clean-room vGSP RPC header magic (`"VGSP"`).
pub const M40_RPC_MAGIC: u32 = 0x5647_5350;
/// Supported clean-room vGSP RPC framing version.
pub const M40_RPC_VERSION: u16 = 1;
/// Fixed RPC header size in bytes.
pub const M40_RPC_HEADER_BYTES: usize = 24;
/// Maximum permitted RPC payload size in bytes (64 KiB).
pub const M40_RPC_MAX_PAYLOAD_BYTES: usize = 65_536;
/// Highest allowlisted tenant RPC command ID (`0x0001..=0x000A`).
pub const M40_RPC_MAX_ALLOW_ID: u32 = 0x000A;
/// Hardware VRAM page size in bytes (4 KiB).
pub const M40_VRAM_PAGE_BYTES: u64 = 4_096;
/// 4 GiB VRAM profile size in bytes.
pub const M40_VRAM_4G_BYTES: u64 = 4_294_967_296;
/// 8 GiB VRAM profile size in bytes.
pub const M40_VRAM_8G_BYTES: u64 = 8_589_934_592;
/// 12 GiB VRAM profile size in bytes.
pub const M40_VRAM_12G_BYTES: u64 = 12_884_901_888;
/// GMMU PTE present bit.
pub const M40_GMMU_PTE_PRESENT: u64 = 1;
/// GMMU PTE writable bit.
pub const M40_GMMU_PTE_WRITABLE: u64 = 2;
/// Mask of permitted GMMU PTE flag bits.
pub const M40_GMMU_PTE_VALID_MASK: u64 = 3;
/// Virtualized BAR0 window size in bytes (1 MiB).
pub const M40_BAR0_MAX_OFFSET: u64 = 1_048_576;
/// Read-only BAR0 prefix end offset in bytes.
pub const M40_BAR0_READONLY_END: u64 = 256;
/// Samsung PCI vendor ID.
pub const M40_PCI_VENDOR_SAMSUNG: u16 = 0x144D;
/// Protected primary NVMe device ID (`144d:a80a`).
pub const M40_PCI_DEV_NVME_PRIMARY: u16 = 0xA80A;
/// Protected secondary NVMe device ID (`144d:a80c`).
pub const M40_PCI_DEV_NVME_SECONDARY: u16 = 0xA80C;
/// NVIDIA PCI vendor ID.
pub const M40_PCI_VENDOR_NVIDIA: u16 = 0x10DE;
/// RTX 4090 GPU device ID (`10de:2684`).
pub const M40_PCI_DEV_RTX4090_GPU: u16 = 0x2684;
/// RTX 4090 HDMI audio device ID (`10de:22ba`).
pub const M40_PCI_DEV_RTX4090_AUDIO: u16 = 0x22BA;
/// PCI base class: Mass Storage Controller.
pub const M40_PCI_CLASS_MASS_STORAGE: u8 = 0x01;
/// PCI base class: Display Controller.
pub const M40_PCI_CLASS_DISPLAY: u8 = 0x03;

/// Error returned by Milestone M40 Purple-Team audit predicates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum M40AuditError {
    /// RPC header/payload framing violated magic, version, flags, or exact length.
    MalformedRpcFrame,
    /// Privileged (`0x1000..=0x5FFF`) or unknown RPC command rejected.
    RpcCommandDenied,
    /// Uniform guest-facing error hiding cross-tenant handle existence.
    HandleNotFound,
    /// VRAM slices overlapped, overflowed, or attempted reuse before scrub completed.
    VramIsolationViolation,
    /// GMMU PTE was unaligned, out-of-slice, privileged, or writable without present.
    InvalidGmmuPte,
    /// BAR0/BAR1 register or aperture access escaped allowed window.
    BarAccessDenied,
    /// Mediated attach denied (storage, non-display class, double-attach, or missing opt-in/FLR).
    MdevAttachDenied,
    /// Attempted to charge TSG runtime outside the `Running` state.
    InvalidTsgState,
    /// Non-zero GPL-2.0 or `open-iov` contamination hits detected.
    LicenseContamination,
}

/// Audits untrusted GSP-RM RPC framing and strict default-deny allowlist (`M40-7`).
pub fn check_rpc_frame_and_allowlist(bytes: &[u8]) -> Result<u32, M40AuditError> {
    if bytes.len() < M40_RPC_HEADER_BYTES {
        return Err(M40AuditError::MalformedRpcFrame);
    }
    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
    let func_id = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let seq_id = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    let payload_len = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let status = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);

    if magic != M40_RPC_MAGIC || version != M40_RPC_VERSION {
        return Err(M40AuditError::MalformedRpcFrame);
    }
    if (flags & !0x0007) != 0 || flags.count_ones() != 1 {
        return Err(M40AuditError::MalformedRpcFrame);
    }
    if (payload_len as usize) > M40_RPC_MAX_PAYLOAD_BYTES {
        return Err(M40AuditError::MalformedRpcFrame);
    }
    if (flags == 1 || flags == 2) && seq_id == 0 {
        return Err(M40AuditError::MalformedRpcFrame);
    }
    if (flags == 1 || flags == 4) && status != 0 {
        return Err(M40AuditError::MalformedRpcFrame);
    }
    let Some(total) = M40_RPC_HEADER_BYTES.checked_add(payload_len as usize) else {
        return Err(M40AuditError::MalformedRpcFrame);
    };
    if bytes.len() != total {
        return Err(M40AuditError::MalformedRpcFrame);
    }
    if func_id == 0 || func_id > M40_RPC_MAX_ALLOW_ID {
        return Err(M40AuditError::RpcCommandDenied);
    }
    Ok(func_id)
}

/// Maps internal cross-tenant probing outcomes to uniform `HandleNotFound` (`M40-5`).
pub const fn check_guest_handle_uniform_err(
    owner_tenant: u32,
    caller_tenant: u32,
    exists: bool,
) -> Result<(), M40AuditError> {
    if !exists || owner_tenant == 0 || caller_tenant == 0 || owner_tenant != caller_tenant {
        return Err(M40AuditError::HandleNotFound);
    }
    Ok(())
}

/// Verifies two VRAM slices are disjoint and the target slice is cleanly scrubbed (`M40-4`).
pub const fn check_vram_disjoint_and_scrubbed(
    a_base: u64,
    a_size: u64,
    b_base: u64,
    b_size: u64,
    scrubbed_bytes: u64,
    reuse_ready: bool,
) -> Result<(), M40AuditError> {
    if a_size == 0 || b_size == 0 {
        return Err(M40AuditError::VramIsolationViolation);
    }
    let Some(a_end) = a_base.checked_add(a_size) else {
        return Err(M40AuditError::VramIsolationViolation);
    };
    let Some(b_end) = b_base.checked_add(b_size) else {
        return Err(M40AuditError::VramIsolationViolation);
    };
    if !(a_end <= b_base || b_end <= a_base) {
        return Err(M40AuditError::VramIsolationViolation);
    }
    if reuse_ready && scrubbed_bytes < a_size {
        return Err(M40AuditError::VramIsolationViolation);
    }
    Ok(())
}

/// Strict GMMU PTE check rejecting `WRITABLE` without `PRESENT` (`M40-1`).
pub const fn check_gmmu_pte_strict(
    target_pa: u64,
    page_size: u64,
    flags: u64,
    slice_base: u64,
    slice_size: u64,
    slice_allocated: bool,
) -> Result<(), M40AuditError> {
    if !slice_allocated || (flags & !M40_GMMU_PTE_VALID_MASK) != 0 {
        return Err(M40AuditError::InvalidGmmuPte);
    }
    if (flags & M40_GMMU_PTE_WRITABLE) != 0 && (flags & M40_GMMU_PTE_PRESENT) == 0 {
        return Err(M40AuditError::InvalidGmmuPte);
    }
    if page_size != M40_VRAM_PAGE_BYTES && page_size != 2_097_152 {
        return Err(M40AuditError::InvalidGmmuPte);
    }
    let mask = page_size - 1;
    if (target_pa & mask) != 0 {
        return Err(M40AuditError::InvalidGmmuPte);
    }
    let Some(t_end) = target_pa.checked_add(page_size) else {
        return Err(M40AuditError::InvalidGmmuPte);
    };
    let Some(s_end) = slice_base.checked_add(slice_size) else {
        return Err(M40AuditError::InvalidGmmuPte);
    };
    if target_pa < slice_base || t_end > s_end {
        return Err(M40AuditError::InvalidGmmuPte);
    }
    Ok(())
}

/// Verifies BAR0 register writes and BAR1 VRAM aperture accesses stay confined (`M40-3`).
pub const fn check_bar0_and_bar1_bounds(
    is_bar1: bool,
    offset: u64,
    width: u64,
    is_write: bool,
    slice_size: u64,
) -> Result<(), M40AuditError> {
    if width != 4 && width != 8 {
        return Err(M40AuditError::BarAccessDenied);
    }
    if (offset & (width - 1)) != 0 {
        return Err(M40AuditError::BarAccessDenied);
    }
    let Some(end) = offset.checked_add(width) else {
        return Err(M40AuditError::BarAccessDenied);
    };
    if is_bar1 {
        if end > slice_size {
            return Err(M40AuditError::BarAccessDenied);
        }
    } else if end > M40_BAR0_MAX_OFFSET || (is_write && offset < M40_BAR0_READONLY_END) {
        return Err(M40AuditError::BarAccessDenied);
    }
    Ok(())
}

/// Strict `vfio-mdev` attach check enforcing display class, FLR-before-rebind,
/// no double-attach, and M28.6 denylist (`M40-2`).
#[allow(clippy::too_many_arguments)]
pub const fn check_mdev_attach_strict(
    vendor_id: u16,
    device_id: u16,
    base_class: u8,
    is_rpool: bool,
    is_boot: bool,
    already_attached: bool,
    flr_completed: bool,
    opt_in_mediated: bool,
    host_restore_armed: bool,
) -> Result<(), M40AuditError> {
    let blocked_nvme = vendor_id == M40_PCI_VENDOR_SAMSUNG
        && (device_id == M40_PCI_DEV_NVME_PRIMARY || device_id == M40_PCI_DEV_NVME_SECONDARY);
    if blocked_nvme || base_class == M40_PCI_CLASS_MASS_STORAGE || is_rpool || is_boot {
        return Err(M40AuditError::MdevAttachDenied);
    }
    if already_attached || !flr_completed {
        return Err(M40AuditError::MdevAttachDenied);
    }
    let is_rtx4090_audio =
        vendor_id == M40_PCI_VENDOR_NVIDIA && device_id == M40_PCI_DEV_RTX4090_AUDIO;
    if base_class != M40_PCI_CLASS_DISPLAY && !is_rtx4090_audio {
        return Err(M40AuditError::MdevAttachDenied);
    }
    let is_rtx4090_gpu = vendor_id == M40_PCI_VENDOR_NVIDIA && device_id == M40_PCI_DEV_RTX4090_GPU;
    if (is_rtx4090_gpu || is_rtx4090_audio) && (!opt_in_mediated || !host_restore_armed) {
        return Err(M40AuditError::MdevAttachDenied);
    }
    Ok(())
}

/// Ensures TSG runtime charges are accepted strictly while `Running` (`M40-6`).
pub const fn check_tsg_charge_running_only(is_running: bool) -> Result<(), M40AuditError> {
    if !is_running {
        return Err(M40AuditError::InvalidTsgState);
    }
    Ok(())
}

/// Verifies zero GPL-2.0 / `open-iov` contamination across both repositories (`M40-9`).
pub const fn check_zero_gpl2_provenance(
    elysia_hits: u32,
    realm_hits: u32,
) -> Result<(), M40AuditError> {
    if elysia_hits != 0 || realm_hits != 0 {
        return Err(M40AuditError::LicenseContamination);
    }
    Ok(())
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use alloc::vec;

    fn make_frame(
        func_id: u32,
        payload_len: u32,
        flags: u16,
        seq: u32,
        status: u32,
    ) -> vec::Vec<u8> {
        let mut buf = vec![0u8; M40_RPC_HEADER_BYTES + payload_len as usize];
        buf[0..4].copy_from_slice(&M40_RPC_MAGIC.to_le_bytes());
        buf[4..6].copy_from_slice(&M40_RPC_VERSION.to_le_bytes());
        buf[6..8].copy_from_slice(&flags.to_le_bytes());
        buf[8..12].copy_from_slice(&func_id.to_le_bytes());
        buf[12..16].copy_from_slice(&seq.to_le_bytes());
        buf[16..20].copy_from_slice(&payload_len.to_le_bytes());
        buf[20..24].copy_from_slice(&status.to_le_bytes());
        buf
    }

    #[test]
    fn rpc_framing_and_privileged_opcode_denial() {
        let ok = make_frame(0x0001, 4, 1, 7, 0);
        assert_eq!(check_rpc_frame_and_allowlist(&ok), Ok(0x0001));

        let mut trailing = ok.clone();
        trailing.push(0xAA);
        assert_eq!(
            check_rpc_frame_and_allowlist(&trailing),
            Err(M40AuditError::MalformedRpcFrame)
        );
        let priv_vbios = make_frame(0x1000, 0, 1, 8, 0);
        assert_eq!(
            check_rpc_frame_and_allowlist(&priv_vbios),
            Err(M40AuditError::RpcCommandDenied)
        );
        let priv_dma = make_frame(0x5FFF, 0, 1, 9, 0);
        assert_eq!(
            check_rpc_frame_and_allowlist(&priv_dma),
            Err(M40AuditError::RpcCommandDenied)
        );
    }

    #[test]
    fn vram_gmmu_bar_and_handle_uniformity() {
        assert_eq!(
            check_guest_handle_uniform_err(1, 2, true),
            Err(M40AuditError::HandleNotFound)
        );
        assert_eq!(
            check_guest_handle_uniform_err(1, 2, false),
            Err(M40AuditError::HandleNotFound)
        );
        assert_eq!(
            check_vram_disjoint_and_scrubbed(
                0x1_0000_0000,
                M40_VRAM_4G_BYTES,
                0x2_0000_0000,
                M40_VRAM_8G_BYTES,
                M40_VRAM_4G_BYTES,
                true
            ),
            Ok(())
        );
        assert_eq!(
            check_vram_disjoint_and_scrubbed(
                0x1_0000_0000,
                M40_VRAM_4G_BYTES,
                0x2_0000_0000,
                M40_VRAM_8G_BYTES,
                16_777_216,
                true
            ),
            Err(M40AuditError::VramIsolationViolation)
        );
        // WRITABLE without PRESENT rejected.
        assert_eq!(
            check_gmmu_pte_strict(
                0x1_0000_0000,
                4096,
                M40_GMMU_PTE_WRITABLE,
                0x1_0000_0000,
                M40_VRAM_4G_BYTES,
                true
            ),
            Err(M40AuditError::InvalidGmmuPte)
        );
        assert_eq!(
            check_gmmu_pte_strict(
                0x1_0000_0000,
                4096,
                M40_GMMU_PTE_VALID_MASK,
                0x1_0000_0000,
                M40_VRAM_4G_BYTES,
                true
            ),
            Ok(())
        );
        assert_eq!(
            check_bar0_and_bar1_bounds(false, 0x10, 4, true, M40_VRAM_4G_BYTES),
            Err(M40AuditError::BarAccessDenied)
        );
        assert_eq!(
            check_bar0_and_bar1_bounds(true, M40_VRAM_4G_BYTES, 4, false, M40_VRAM_4G_BYTES),
            Err(M40AuditError::BarAccessDenied)
        );
    }

    #[test]
    fn mdev_strict_tsg_and_license_checks() {
        // RTX 4090 allowed only with opt-in + restore armed + FLR complete.
        assert_eq!(
            check_mdev_attach_strict(0x10DE, 0x2684, 0x03, false, false, false, true, true, true),
            Ok(())
        );
        // Non-display NIC class rejected.
        assert_eq!(
            check_mdev_attach_strict(
                0x8086, 0x1234, 0x02, false, false, false, true, false, false
            ),
            Err(M40AuditError::MdevAttachDenied)
        );
        // Double-attach / un-FLR'd rejected.
        assert_eq!(
            check_mdev_attach_strict(0x10DE, 0x2684, 0x03, false, false, true, true, true, true),
            Err(M40AuditError::MdevAttachDenied)
        );
        assert_eq!(
            check_mdev_attach_strict(0x10DE, 0x2684, 0x03, false, false, false, false, true, true),
            Err(M40AuditError::MdevAttachDenied)
        );
        // M28.6 storage denylist.
        assert_eq!(
            check_mdev_attach_strict(0x144D, 0xA80A, 0x03, false, false, false, true, true, true),
            Err(M40AuditError::MdevAttachDenied)
        );
        assert_eq!(
            check_tsg_charge_running_only(false),
            Err(M40AuditError::InvalidTsgState)
        );
        assert_eq!(check_zero_gpl2_provenance(0, 0), Ok(()));
    }
}
