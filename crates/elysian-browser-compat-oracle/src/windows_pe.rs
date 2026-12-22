//! PE/COFF header validation and Wine/`ntsync`/SUD/DXVK readiness (`DAB-262`).

/// DOS header magic (`"MZ"`).
pub const DOS_MAGIC: u16 = 0x5A4D;

/// PE signature (`"PE\0\0"`).
pub const PE_SIGNATURE: u32 = 0x0000_4550;

/// COFF machine ID for x86-64.
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;

/// COFF machine ID for ARM64.
pub const IMAGE_FILE_MACHINE_ARM64: u16 = 0xAA64;

/// Maximum permitted COFF section count for bounded header inspection.
pub const MAX_PE_SECTIONS: u16 = 96;

/// Target architecture parsed from a PE/COFF header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeArch {
    /// `x86_64` (`0x8664`).
    Amd64,
    /// `aarch64` (`0xAA64`).
    Arm64,
}

/// Errors emitted while validating a PE/COFF image header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeError {
    /// Buffer too short to hold DOS, PE, or COFF header fields.
    Truncated,
    /// Missing `"MZ"` DOS header magic.
    BadDosMagic,
    /// `e_lfanew` points outside the supplied buffer or overflows.
    BadPeOffset,
    /// Missing `"PE\0\0"` signature at `e_lfanew`.
    BadPeSignature,
    /// Unsupported COFF machine ID.
    UnsupportedMachine,
    /// Section count is zero or exceeds [`MAX_PE_SECTIONS`].
    InvalidSectionCount,
    /// Section range overflows or exceeds image bounds.
    SectionOutOfBounds,
}

/// Validated summary of a PE/COFF header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeHeaderSummary {
    /// Target machine architecture.
    pub arch: PeArch,
    /// Byte offset of the `"PE\0\0"` signature.
    pub pe_offset: usize,
    /// Number of sections declared in the COFF header.
    pub section_count: u16,
    /// Size of the optional header in bytes.
    pub opt_header_size: u16,
}

/// Pure section-range bounds helper for zero-`kani::assume` proofs.
#[must_use]
pub const fn section_range_in_bounds(offset: u64, size: u64, file_len: u64) -> bool {
    match offset.checked_add(size) {
        Some(end) => end <= file_len,
        None => false,
    }
}

fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let slice = bytes.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let slice = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Parse and bounds-check the DOS, PE signature, and COFF header fields.
pub fn parse_pe_header(bytes: &[u8]) -> Result<PeHeaderSummary, PeError> {
    if bytes.len() < 64 {
        return Err(PeError::Truncated);
    }
    if read_u16_le(bytes, 0).ok_or(PeError::Truncated)? != DOS_MAGIC {
        return Err(PeError::BadDosMagic);
    }
    let pe_offset_u32 = read_u32_le(bytes, 0x3C).ok_or(PeError::Truncated)?;
    let pe_offset = usize::try_from(pe_offset_u32).map_err(|_| PeError::BadPeOffset)?;
    let coff_end = pe_offset.checked_add(24).ok_or(PeError::BadPeOffset)?;
    if coff_end > bytes.len() {
        return Err(PeError::BadPeOffset);
    }
    if read_u32_le(bytes, pe_offset).ok_or(PeError::Truncated)? != PE_SIGNATURE {
        return Err(PeError::BadPeSignature);
    }
    let machine = read_u16_le(bytes, pe_offset + 4).ok_or(PeError::Truncated)?;
    let arch = match machine {
        IMAGE_FILE_MACHINE_AMD64 => PeArch::Amd64,
        IMAGE_FILE_MACHINE_ARM64 => PeArch::Arm64,
        _ => return Err(PeError::UnsupportedMachine),
    };
    let section_count = read_u16_le(bytes, pe_offset + 6).ok_or(PeError::Truncated)?;
    if section_count == 0 || section_count > MAX_PE_SECTIONS {
        return Err(PeError::InvalidSectionCount);
    }
    let opt_header_size = read_u16_le(bytes, pe_offset + 20).ok_or(PeError::Truncated)?;
    let table_start = coff_end
        .checked_add(usize::from(opt_header_size))
        .ok_or(PeError::SectionOutOfBounds)?;
    let table_bytes = usize::from(section_count)
        .checked_mul(40)
        .ok_or(PeError::SectionOutOfBounds)?;
    if !section_range_in_bounds(table_start as u64, table_bytes as u64, bytes.len() as u64) {
        return Err(PeError::SectionOutOfBounds);
    }
    Ok(PeHeaderSummary {
        arch,
        pe_offset,
        section_count,
        opt_header_size,
    })
}

/// Runtime capability profile for Windows browser/Electron execution over
/// Wine/`ntsync`/SUD/DXVK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WineDxvkCapabilities {
    /// Wine PE loader present and matching image arch.
    pub wine_loader_ok: bool,
    /// `ntsync` kernel synchronization fd available.
    pub ntsync_ok: bool,
    /// Syscall User Dispatch (SUD) enabled for NT syscall redirection.
    pub sud_ok: bool,
    /// DXVK Vulkan translation layer available.
    pub dxvk_ok: bool,
    /// Browser GPU sandbox IPC isolation active.
    pub gpu_sandbox_ok: bool,
}

/// Pure usability gate for compiled Windows Chromium/Electron apps.
#[must_use]
pub const fn is_windows_browser_usable(caps: WineDxvkCapabilities) -> bool {
    caps.wine_loader_ok && caps.ntsync_ok && caps.sud_ok && caps.dxvk_ok && caps.gpu_sandbox_ok
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_pe(machine: u16, sections: u16) -> Vec<u8> {
        let pe_off = 0x80usize;
        let opt_size = 0u16;
        let total = pe_off + 24 + usize::from(sections) * 40;
        let mut buf = vec![0u8; total];
        buf[0..2].copy_from_slice(&DOS_MAGIC.to_le_bytes());
        buf[0x3C..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
        buf[pe_off..pe_off + 4].copy_from_slice(&PE_SIGNATURE.to_le_bytes());
        buf[pe_off + 4..pe_off + 6].copy_from_slice(&machine.to_le_bytes());
        buf[pe_off + 6..pe_off + 8].copy_from_slice(&sections.to_le_bytes());
        buf[pe_off + 20..pe_off + 22].copy_from_slice(&opt_size.to_le_bytes());
        buf
    }

    #[test]
    fn parses_valid_amd64_and_rejects_bad_headers() {
        let ok = sample_pe(IMAGE_FILE_MACHINE_AMD64, 3);
        let parsed = parse_pe_header(&ok).unwrap();
        assert_eq!(parsed.arch, PeArch::Amd64);
        assert_eq!(parsed.section_count, 3);

        let mut bad = ok.clone();
        bad[0] = 0;
        assert_eq!(parse_pe_header(&bad), Err(PeError::BadDosMagic));
        assert_eq!(
            parse_pe_header(&sample_pe(0x1234, 1)),
            Err(PeError::UnsupportedMachine)
        );
    }
}
