//! Bounded PE32+/COFF and UKI section validator for `ElyLD-PE` and `PhiLia093`.

use crate::boot::UefiError;

/// COFF machine type for x86-64 UEFI executables.
pub const IMAGE_FILE_MACHINE_X64: u16 = 0x8664;
/// COFF machine type for AArch64 UEFI executables.
pub const IMAGE_FILE_MACHINE_ARM64: u16 = 0xaa64;
/// Optional header magic for PE32+.
pub const PE32_PLUS_MAGIC: u16 = 0x20b;
/// Maximum section headers accepted during pre-boot validation (`CWE-400`).
pub const MAX_PE_SECTIONS: usize = 32;

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

/// Presence flags for canonical Unified Kernel Image (UKI) sections.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UkiSections {
    /// `.linux` kernel payload present.
    pub has_linux: bool,
    /// `.initrd` initial ramdisk present.
    pub has_initrd: bool,
    /// `.cmdline` kernel command line present.
    pub has_cmdline: bool,
    /// `.osrel` os-release metadata present.
    pub has_osrel: bool,
    /// `.sbat` SBAT generation metadata present.
    pub has_sbat: bool,
}

impl UkiSections {
    /// Returns `true` when all mandatory UKI sections (`.linux`, `.osrel`, `.sbat`) exist.
    #[must_use]
    pub const fn is_complete_uki(self) -> bool {
        self.has_linux && self.has_osrel && self.has_sbat
    }
}

/// Parsed summary of a validated PE32+/COFF image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeUkiInfo {
    /// COFF machine (`IMAGE_FILE_MACHINE_X64` or `IMAGE_FILE_MACHINE_ARM64`).
    pub machine: u16,
    /// Number of validated sections.
    pub section_count: usize,
    /// Detected UKI section flags.
    pub uki: UkiSections,
}

fn read_u16(bytes: &[u8], off: usize) -> Option<u16> {
    let slice = bytes.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], off: usize) -> Option<u32> {
    let slice = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Validates a PE32+/COFF image buffer, enforcing architecture, bounds, and strict W^X.
pub fn validate_pe_uki(bytes: &[u8]) -> Result<PeUkiInfo, UefiError> {
    if bytes.len() < 64 || &bytes[0..2] != b"MZ" {
        return Err(UefiError::InvalidImage("missing MZ DOS header"));
    }
    let pe_off = usize::try_from(
        read_u32(bytes, 0x3c).ok_or(UefiError::InvalidImage("truncated e_lfanew"))?,
    )
    .map_err(|_| UefiError::InvalidImage("e_lfanew overflow"))?;
    let pe_sig = bytes
        .get(
            pe_off
                ..pe_off
                    .checked_add(4)
                    .ok_or(UefiError::InvalidImage("PE offset overflow"))?,
        )
        .ok_or(UefiError::InvalidImage("PE signature out of bounds"))?;
    if pe_sig != b"PE\0\0" {
        return Err(UefiError::InvalidImage("invalid PE signature"));
    }
    let coff = pe_off
        .checked_add(4)
        .ok_or(UefiError::InvalidImage("COFF offset overflow"))?;
    let machine = read_u16(bytes, coff).ok_or(UefiError::InvalidImage("truncated machine"))?;
    if machine != IMAGE_FILE_MACHINE_X64 && machine != IMAGE_FILE_MACHINE_ARM64 {
        return Err(UefiError::InvalidImage("unsupported PE machine type"));
    }
    let num_sections = usize::from(
        read_u16(bytes, coff + 2).ok_or(UefiError::InvalidImage("truncated section count"))?,
    );
    if num_sections == 0 || num_sections > MAX_PE_SECTIONS {
        return Err(UefiError::InvalidImage("invalid PE section count"));
    }
    let opt_size = usize::from(
        read_u16(bytes, coff + 16).ok_or(UefiError::InvalidImage("truncated opt header size"))?,
    );
    let opt_off = coff
        .checked_add(20)
        .ok_or(UefiError::InvalidImage("optional header overflow"))?;
    let magic = read_u16(bytes, opt_off).ok_or(UefiError::InvalidImage("truncated PE magic"))?;
    if magic != PE32_PLUS_MAGIC {
        return Err(UefiError::InvalidImage("expected PE32+ magic 0x20b"));
    }
    let sec_table = opt_off
        .checked_add(opt_size)
        .ok_or(UefiError::InvalidImage("section table overflow"))?;
    let mut uki = UkiSections::default();

    for i in 0..num_sections {
        let entry = sec_table
            .checked_add(i * 40)
            .ok_or(UefiError::InvalidImage("section entry overflow"))?;
        let name_raw = bytes
            .get(
                entry
                    ..entry
                        .checked_add(8)
                        .ok_or(UefiError::InvalidImage("name overflow"))?,
            )
            .ok_or(UefiError::InvalidImage("section header out of bounds"))?;
        let raw_size = usize::try_from(
            read_u32(bytes, entry + 16).ok_or(UefiError::InvalidImage("truncated raw_size"))?,
        )
        .map_err(|_| UefiError::InvalidImage("raw_size overflow"))?;
        let raw_ptr = usize::try_from(
            read_u32(bytes, entry + 20).ok_or(UefiError::InvalidImage("truncated raw_ptr"))?,
        )
        .map_err(|_| UefiError::InvalidImage("raw_ptr overflow"))?;
        let chars =
            read_u32(bytes, entry + 36).ok_or(UefiError::InvalidImage("truncated chars"))?;
        if (chars & IMAGE_SCN_MEM_WRITE) != 0 && (chars & IMAGE_SCN_MEM_EXECUTE) != 0 {
            return Err(UefiError::InvalidImage("W+X PE section forbidden"));
        }
        if raw_size > 0 {
            let end = raw_ptr
                .checked_add(raw_size)
                .ok_or(UefiError::InvalidImage("section raw end overflow"))?;
            if end > bytes.len() {
                return Err(UefiError::InvalidImage("section data out of bounds"));
            }
        }
        let end_nul = name_raw.iter().position(|&b| b == 0).unwrap_or(8);
        match &name_raw[..end_nul] {
            b".linux" => uki.has_linux = true,
            b".initrd" => uki.has_initrd = true,
            b".cmdline" => uki.has_cmdline = true,
            b".osrel" => uki.has_osrel = true,
            b".sbat" => uki.has_sbat = true,
            _ => {}
        }
    }

    Ok(PeUkiInfo {
        machine,
        section_count: num_sections,
        uki,
    })
}
