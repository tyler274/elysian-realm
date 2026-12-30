//! Dual-arch `PhiLia093 -> Elysia` pre-boot handover contract.

use crate::boot::{UefiBootState, UefiError, UefiPhase};
use crate::memory::EFI_PAGE_SIZE;
use crate::tpm::Tpm2PcrBank;

/// Supported UEFI handover target architectures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UefiArch {
    /// x86-64 UEFI (`IMAGE_FILE_MACHINE_X64`, ACPI RSDP required).
    X86_64,
    /// AArch64 UEFI (`IMAGE_FILE_MACHINE_ARM64`, DTB or ACPI RSDP required).
    AArch64,
}

/// GOP framebuffer geometry transferred across `ExitBootServices`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FramebufferInfo {
    /// Physical base address (page-aligned when present).
    pub base: u64,
    /// Horizontal resolution in pixels.
    pub width: u32,
    /// Vertical resolution in pixels.
    pub height: u32,
    /// Bytes per scanline (`>= width * 4`).
    pub stride_bytes: u32,
}

impl FramebufferInfo {
    /// Returns the checked total framebuffer byte size.
    #[must_use]
    pub fn byte_len(self) -> Option<u64> {
        let min_stride = u64::from(self.width).checked_mul(4)?;
        if u64::from(self.stride_bytes) < min_stride {
            return None;
        }
        u64::from(self.stride_bytes).checked_mul(u64::from(self.height))
    }
}

/// Handover descriptor passed from `PhiLia093` into `Elysia` after `ExitBootServices`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandoverContract {
    /// Target CPU architecture.
    pub arch: UefiArch,
    /// `map_key` captured immediately before `ExitBootServices`.
    pub map_key: u64,
    /// ACPI RSDP physical address (`0` if absent).
    pub acpi_rsdp: u64,
    /// Flattened Device Tree physical address (`0` if absent).
    pub dtb_addr: u64,
    /// Proposed kernel initial heap region base (page-aligned).
    pub kernel_heap_base: u64,
    /// Proposed kernel initial heap size in bytes (`> 0`).
    pub kernel_heap_size: u64,
    /// Optional GOP framebuffer info.
    pub framebuffer: Option<FramebufferInfo>,
    /// Whether measured boot (TPM2 PCR extension) is mandatory.
    pub require_measured_boot: bool,
}

/// Validates that `contract` is safe for `PhiLia093` to hand off to `Elysia`.
pub fn validate_handover(
    boot: &UefiBootState,
    pcr_bank: &Tpm2PcrBank,
    contract: HandoverContract,
) -> Result<(), UefiError> {
    if boot.phase() != UefiPhase::Exited {
        return Err(UefiError::Unsupported(
            "handover requires ExitBootServices completion",
        ));
    }
    if contract.map_key == 0 || contract.map_key != boot.memory_map().map_key() {
        return Err(UefiError::StaleMapKey);
    }
    if !boot.memory_map().is_valid() {
        return Err(UefiError::MemoryOverlap);
    }
    match contract.arch {
        UefiArch::X86_64 => {
            if contract.acpi_rsdp == 0 || !contract.acpi_rsdp.is_multiple_of(8) {
                return Err(UefiError::InvalidParameter(
                    "x86_64 requires aligned ACPI RSDP",
                ));
            }
        }
        UefiArch::AArch64 => {
            let has_acpi = contract.acpi_rsdp != 0 && contract.acpi_rsdp.is_multiple_of(8);
            let has_dtb = contract.dtb_addr != 0 && contract.dtb_addr.is_multiple_of(8);
            if !has_acpi && !has_dtb {
                return Err(UefiError::InvalidParameter(
                    "aarch64 requires ACPI RSDP or DTB",
                ));
            }
        }
    }
    if contract.kernel_heap_size == 0
        || !contract.kernel_heap_base.is_multiple_of(EFI_PAGE_SIZE)
        || contract
            .kernel_heap_base
            .checked_add(contract.kernel_heap_size)
            .is_none()
    {
        return Err(UefiError::InvalidParameter("invalid kernel heap bounds"));
    }
    if boot
        .memory_map()
        .overlaps_preserved_region(contract.kernel_heap_base, contract.kernel_heap_size)
    {
        return Err(UefiError::MemoryOverlap);
    }
    if let Some(fb) = contract.framebuffer
        && (fb.base == 0 || !fb.base.is_multiple_of(EFI_PAGE_SIZE) || fb.byte_len().is_none())
    {
        return Err(UefiError::InvalidParameter(
            "invalid GOP framebuffer descriptor",
        ));
    }
    if contract.require_measured_boot
        && (pcr_bank.total_events() == 0 || !pcr_bank.verify_event_log())
    {
        return Err(UefiError::SecurityViolation(
            "measured boot requires verified TPM2 PCR event log",
        ));
    }
    Ok(())
}
