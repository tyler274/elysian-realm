//! Adversarial audit predicates for Milestone M39 (`98A`-`98E`).

/// Maximum nested Fast-VEH frames (`Elysia` `fast_veh.rs:13`).
pub const M39_MAX_VEH_NESTED_DEPTH: u8 = 16;
/// Permitted unprivileged x86-64 `RFLAGS` bits (`Elysia` `fast_veh.rs:18`).
pub const M39_VEH_USER_RFLAGS_MASK: u64 = 0x0000_0000_0000_0CD5;
/// Canonical 48-bit user VA ceiling (`1 << 47`).
pub const M39_USER_VA_LIMIT_48: u64 = 140_737_488_355_328;
/// Canonical 48-bit kernel VA base (`0xFFFF_8000_0000_0000`).
pub const M39_KERNEL_VA_BASE_48: u64 = 18_446_603_336_221_196_288;
/// Required 16-byte TEB alignment.
pub const M39_TEB_ALIGN: u64 = 16;
/// Maximum `VirtualAlloc2` placeholder regions per table.
pub const M39_MAX_PLACEHOLDER_REGIONS: usize = 512;
/// Maximum pages per `MEM_WRITE_WATCH` bitmap (16 MiB window).
pub const M39_MAX_WRITE_WATCH_PAGES: usize = 4096;
/// Recommended aggregate placeholder virtual-byte ceiling (64 GiB).
pub const M39_MAX_PLACEHOLDER_BYTES: u64 = 68_719_476_736;
/// Maximum queued DirectStorage read requests.
pub const M39_DIRECTSTORAGE_MAX_QUEUE: usize = 256;
/// Required sector/DMA alignment for NVMe-to-VRAM P2P reads.
pub const M39_DIRECTSTORAGE_DMA_ALIGN: u64 = 4096;
/// Fixed DualSense USB input report size in bytes.
pub const M39_DUALSENSE_INPUT_BYTES: usize = 64;
/// Fixed DualSense USB output report size in bytes.
pub const M39_DUALSENSE_OUTPUT_BYTES: usize = 48;
/// Maximum queued RT `hidraw` DualSense reports.
pub const M39_DUALSENSE_MAX_QUEUE: usize = 64;
/// Maximum supported DualSense adaptive trigger mode.
pub const M39_DUALSENSE_MAX_TRIGGER_MODE: u8 = 6;
/// Maximum queued IOCP completion packets.
pub const M39_IOCP_MAX_ENTRIES: usize = 1024;
/// Maximum IOCP concurrency hint.
pub const M39_IOCP_MAX_CONCURRENCY: u32 = 256;
/// Maximum `SRWLock`/`WaitOnAddress` spin iterations before yielding.
pub const M39_SRWLOCK_MAX_SPIN_ITERS: u32 = 64;
/// Minimum supported VRR refresh period in nanoseconds.
pub const M39_VRR_MIN_PERIOD_NS: u64 = 1_000_000;
/// Maximum supported VRR refresh period in nanoseconds.
pub const M39_VRR_MAX_PERIOD_NS: u64 = 41_666_667;
/// Maximum HDR10 mastering peak luminance in nits.
pub const M39_HDR10_MAX_NITS: u32 = 10_000;

/// Error returned by Milestone M39 Purple-Team audit predicates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum M39AuditError {
    /// Nested Fast-VEH depth reached [`M39_MAX_VEH_NESTED_DEPTH`].
    NestedVehDepth,
    /// Restored `RIP`/`RSP`/VA was zero, non-canonical, or in kernel space.
    InvalidUserVa,
    /// Restored `RSP` violated 16-byte ABI alignment.
    UnalignedStack,
    /// Restored `RFLAGS` attempted to set privileged bits (`IOPL`/`NT`/`IF`/`VM`).
    PrivilegedRflags,
    /// Dual-GS/TEB base violated alignment, aliasing, or `SWAPGS` separation.
    SwapgsViolation,
    /// Placeholder region count, alignment, overflow, or byte quota exceeded.
    VmaQuotaExceeded,
    /// DirectStorage P2P attempted on host-storage/denylisted or non-IOMMU device.
    IommuOrDenylistViolation,
    /// Case-insensitive path escaped the prefix root via traversal or dot segment.
    CaseInsensitiveEscape,
    /// DualSense `hidraw` report length, queue depth, or trigger mode invalid.
    InvalidHidrawReport,
    /// Mode-2 path targeted a protected host directory or contained dot segments.
    Mode2PathDenied,
    /// Non-zero GPL-3.0/LGPL license hits detected across workspace manifests.
    LicenseContamination,
}

/// Strict Fast-VEH context restore audit predicate (`M39-1`).
///
/// Unlike `Elysia` `validate_veh_restore` (which silently masks privileged bits),
/// this predicate fails closed on any privileged `RFLAGS` bit outside
/// `M39_VEH_USER_RFLAGS_MASK | 0x2`.
pub const fn check_fast_veh_restore_strict(
    ip: u64,
    sp: u64,
    flags: u64,
    nested_depth: u8,
) -> Result<(), M39AuditError> {
    if nested_depth >= M39_MAX_VEH_NESTED_DEPTH {
        return Err(M39AuditError::NestedVehDepth);
    }
    if ip == 0 || ip >= M39_USER_VA_LIMIT_48 || sp == 0 || sp >= M39_USER_VA_LIMIT_48 {
        return Err(M39AuditError::InvalidUserVa);
    }
    if (sp & 0xF) != 0 {
        return Err(M39AuditError::UnalignedStack);
    }
    if (flags & !(M39_VEH_USER_RFLAGS_MASK | 0x2)) != 0 {
        return Err(M39AuditError::PrivilegedRflags);
    }
    Ok(())
}

/// Audits Dual-GS `FSGSBASE`/`SWAPGS` separation and non-aliasing (`M39-2`).
pub const fn check_dual_gs_swapgs_isolation(
    fs_base: u64,
    gs_base: u64,
    kernel_gs_base: u64,
) -> Result<(), M39AuditError> {
    if fs_base == 0
        || gs_base == 0
        || fs_base >= M39_USER_VA_LIMIT_48
        || gs_base >= M39_USER_VA_LIMIT_48
    {
        return Err(M39AuditError::InvalidUserVa);
    }
    if (fs_base & (M39_TEB_ALIGN - 1)) != 0 || (gs_base & (M39_TEB_ALIGN - 1)) != 0 {
        return Err(M39AuditError::SwapgsViolation);
    }
    if fs_base == gs_base {
        return Err(M39AuditError::SwapgsViolation);
    }
    if kernel_gs_base < M39_KERNEL_VA_BASE_48 || gs_base == kernel_gs_base {
        return Err(M39AuditError::SwapgsViolation);
    }
    Ok(())
}

/// Audits `VirtualAlloc2` placeholder VA bounds, region cap, and aggregate bytes (`M39-3`).
pub const fn check_placeholder_quota_and_user_va(
    base: u64,
    len: u64,
    existing_regions: usize,
    existing_bytes: u64,
) -> Result<u64, M39AuditError> {
    if existing_regions >= M39_MAX_PLACEHOLDER_REGIONS {
        return Err(M39AuditError::VmaQuotaExceeded);
    }
    if len == 0 || (base & 0xFFF) != 0 || (len & 0xFFF) != 0 {
        return Err(M39AuditError::VmaQuotaExceeded);
    }
    let Some(end) = base.checked_add(len) else {
        return Err(M39AuditError::VmaQuotaExceeded);
    };
    if base == 0 || end > M39_USER_VA_LIMIT_48 {
        return Err(M39AuditError::InvalidUserVa);
    }
    let Some(total_bytes) = existing_bytes.checked_add(len) else {
        return Err(M39AuditError::VmaQuotaExceeded);
    };
    if total_bytes > M39_MAX_PLACEHOLDER_BYTES {
        return Err(M39AuditError::VmaQuotaExceeded);
    }
    Ok(total_bytes)
}

/// Audits DirectStorage P2P IOMMU isolation and host-storage denylist (`M39-4`).
pub const fn check_directstorage_iommu_and_denylist(
    file_offset: u64,
    len: u64,
    iommu_isolated: bool,
    pci_class_mass_storage: bool,
    is_host_boot_disk: bool,
) -> Result<(), M39AuditError> {
    if len == 0 || file_offset.checked_add(len).is_none() {
        return Err(M39AuditError::IommuOrDenylistViolation);
    }
    if (file_offset & (M39_DIRECTSTORAGE_DMA_ALIGN - 1)) != 0
        || (len & (M39_DIRECTSTORAGE_DMA_ALIGN - 1)) != 0
    {
        return Err(M39AuditError::IommuOrDenylistViolation);
    }
    if !iommu_isolated || pci_class_mass_storage || is_host_boot_disk {
        return Err(M39AuditError::IommuOrDenylistViolation);
    }
    Ok(())
}

/// Rejects case-insensitive traversal/symlink-escape segments inside a prefix (`M39-5`).
pub fn check_case_insensitive_confined_path(
    prefix_root: &str,
    candidate: &str,
) -> Result<(), M39AuditError> {
    if prefix_root.is_empty() || candidate.is_empty() {
        return Err(M39AuditError::CaseInsensitiveEscape);
    }
    if candidate.contains('\\') || candidate.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(M39AuditError::CaseInsensitiveEscape);
    }
    if candidate.contains("..")
        || candidate.contains("//")
        || candidate.contains("/./")
        || candidate.ends_with("/.")
    {
        return Err(M39AuditError::CaseInsensitiveEscape);
    }
    let root_b = prefix_root.as_bytes();
    let cand_b = candidate.as_bytes();
    if cand_b.len() <= root_b.len() {
        return Err(M39AuditError::CaseInsensitiveEscape);
    }
    for (a, b) in root_b.iter().zip(cand_b.iter()) {
        if !a.eq_ignore_ascii_case(b) {
            return Err(M39AuditError::CaseInsensitiveEscape);
        }
    }
    Ok(())
}

/// Audits DualSense RT `hidraw` report lengths and trigger modes (`M39-6`).
pub const fn check_dualsense_hidraw_report(
    input_len: usize,
    output_len: usize,
    trigger_left: u8,
    trigger_right: u8,
    queued: usize,
) -> Result<(), M39AuditError> {
    if input_len != M39_DUALSENSE_INPUT_BYTES || output_len != M39_DUALSENSE_OUTPUT_BYTES {
        return Err(M39AuditError::InvalidHidrawReport);
    }
    if trigger_left > M39_DUALSENSE_MAX_TRIGGER_MODE
        || trigger_right > M39_DUALSENSE_MAX_TRIGGER_MODE
    {
        return Err(M39AuditError::InvalidHidrawReport);
    }
    if queued >= M39_DUALSENSE_MAX_QUEUE {
        return Err(M39AuditError::InvalidHidrawReport);
    }
    Ok(())
}

/// Rejects Mode-2 paths matching protected host roots case-insensitively (`M39-8`).
pub fn check_mode2_protected_root_denied(path: &str) -> Result<(), M39AuditError> {
    if path.is_empty()
        || path.contains("..")
        || path.contains("//")
        || path.contains("/./")
        || path.ends_with("/.")
        || path.contains('\\')
    {
        return Err(M39AuditError::Mode2PathDenied);
    }
    let low = path.to_ascii_lowercase();
    let trimmed = low.trim_end_matches('/');
    const ROOTS: [&str; 7] = [
        "/boot",
        "/etc",
        "/rpool",
        "/dev",
        "/proc",
        "/sys",
        "/var/lib/sbctl",
    ];
    for root in ROOTS {
        if trimmed == root
            || (trimmed.starts_with(root) && trimmed.as_bytes().get(root.len()) == Some(&b'/'))
        {
            return Err(M39AuditError::Mode2PathDenied);
        }
    }
    Ok(())
}

/// Verifies zero GPL-3.0 / LGPL hits across scanned manifests and sources (`M39-9`).
pub const fn check_zero_gpl_license_hits(
    elysia_hits: u32,
    realm_hits: u32,
) -> Result<(), M39AuditError> {
    if elysia_hits != 0 || realm_hits != 0 {
        return Err(M39AuditError::LicenseContamination);
    }
    Ok(())
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    const KGS: u64 = 0xFFFF_8000_0001_0000;

    #[test]
    fn fast_veh_and_dual_gs_isolation_checks() {
        assert_eq!(
            check_fast_veh_restore_strict(0x40_1000, 0x7F_0000, 0x042, 0),
            Ok(())
        );
        assert_eq!(
            check_fast_veh_restore_strict(0x40_1000, 0x7F_0000, 0x202, 0),
            Err(M39AuditError::PrivilegedRflags)
        );
        assert_eq!(
            check_fast_veh_restore_strict(0x40_1000, 0x7F_0000, 0x3002, 0),
            Err(M39AuditError::PrivilegedRflags)
        );
        assert_eq!(
            check_fast_veh_restore_strict(0x40_1000, 0x7F_0000, 0x2, M39_MAX_VEH_NESTED_DEPTH),
            Err(M39AuditError::NestedVehDepth)
        );
        assert_eq!(check_dual_gs_swapgs_isolation(0x1000, 0x2000, KGS), Ok(()));
        assert_eq!(
            check_dual_gs_swapgs_isolation(0x1000, 0x1000, KGS),
            Err(M39AuditError::SwapgsViolation)
        );
        assert_eq!(
            check_dual_gs_swapgs_isolation(0x1000, KGS, KGS),
            Err(M39AuditError::InvalidUserVa)
        );
    }

    #[test]
    fn vma_iommu_and_hidraw_bounds_checks() {
        assert_eq!(
            check_placeholder_quota_and_user_va(0x10_0000, 0x4000, 0, 0),
            Ok(0x4000)
        );
        assert_eq!(
            check_placeholder_quota_and_user_va(KGS, 0x4000, 0, 0),
            Err(M39AuditError::InvalidUserVa)
        );
        assert_eq!(
            check_directstorage_iommu_and_denylist(0x1000, 0x4000, true, false, false),
            Ok(())
        );
        assert_eq!(
            check_directstorage_iommu_and_denylist(0x1000, 0x4000, false, false, false),
            Err(M39AuditError::IommuOrDenylistViolation)
        );
        assert_eq!(
            check_directstorage_iommu_and_denylist(0x1000, 0x4000, true, true, false),
            Err(M39AuditError::IommuOrDenylistViolation)
        );
        assert_eq!(check_dualsense_hidraw_report(64, 48, 2, 6, 0), Ok(()));
        assert_eq!(
            check_dualsense_hidraw_report(64, 47, 2, 6, 0),
            Err(M39AuditError::InvalidHidrawReport)
        );
    }

    #[test]
    fn case_insensitive_mode2_and_license_checks() {
        assert_eq!(
            check_case_insensitive_confined_path(
                "/agents/elysian/host/tmp/pfx/",
                "/AGENTS/ELYSIAN/HOST/TMP/PFX/game.exe"
            ),
            Ok(())
        );
        assert_eq!(
            check_case_insensitive_confined_path(
                "/agents/elysian/host/tmp/pfx/",
                "/agents/elysian/host/tmp/pfx/../bar"
            ),
            Err(M39AuditError::CaseInsensitiveEscape)
        );
        assert_eq!(
            check_mode2_protected_root_denied("/DEV/shm"),
            Err(M39AuditError::Mode2PathDenied)
        );
        assert_eq!(
            check_mode2_protected_root_denied("/Proc/self"),
            Err(M39AuditError::Mode2PathDenied)
        );
        assert_eq!(
            check_mode2_protected_root_denied("/SYS/kernel"),
            Err(M39AuditError::Mode2PathDenied)
        );
        assert_eq!(
            check_mode2_protected_root_denied("/agents/elysian/host/tmp/./bad"),
            Err(M39AuditError::Mode2PathDenied)
        );
        assert_eq!(
            check_mode2_protected_root_denied("/agents/elysian/host/tmp/development"),
            Ok(())
        );
        assert_eq!(check_zero_gpl_license_hits(0, 0), Ok(()));
        assert_eq!(
            check_zero_gpl_license_hits(0, 1),
            Err(M39AuditError::LicenseContamination)
        );
    }
}
