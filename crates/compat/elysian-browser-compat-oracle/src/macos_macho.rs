//! Mach-O 64-bit / universal header validation and Darwin/Metal/translation
//! readiness (`DAB-257`).

/// Thin Mach-O 64-bit little-endian magic (`MH_MAGIC_64`).
pub const MH_MAGIC_64: u32 = 0xFEED_FACF;

/// Universal (fat) Mach-O big-endian magic (`FAT_MAGIC`).
pub const FAT_MAGIC: u32 = 0xCAFE_BABE;

/// Mach-O CPU type for `x86_64`.
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;

/// Mach-O CPU type for `arm64`.
pub const CPU_TYPE_ARM64: u32 = 0x0100_000C;

/// Maximum permitted load commands during bounded inspection.
pub const MAX_MACHO_NCMDS: u32 = 256;

/// Target architecture parsed from a Mach-O header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachoArch {
    /// `x86_64` (`0x0100_0007`).
    X86_64,
    /// `arm64` (`0x0100_000C`).
    Arm64,
}

/// Errors emitted while validating a Mach-O header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachoError {
    /// Buffer too short for header fields.
    Truncated,
    /// Unrecognized Mach-O or fat header magic.
    BadMagic,
    /// Unsupported CPU type.
    UnsupportedCpuType,
    /// Zero or excessive load command count.
    InvalidLoadCommands,
    /// `sizeofcmds` overflows or exceeds the supplied buffer.
    LoadCommandsOutOfBounds,
}

/// Validated summary of a thin Mach-O 64-bit header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachoHeaderSummary {
    /// Target CPU architecture.
    pub arch: MachoArch,
    /// Number of load commands.
    pub ncmds: u32,
    /// Byte length of all load commands.
    pub sizeofcmds: u32,
}

/// Pure load-command bounds helper for zero-`kani::assume` proofs.
#[must_use]
pub const fn macho_cmds_in_bounds(ncmds: u32, sizeofcmds: u32, file_len: u64) -> bool {
    if ncmds == 0 || ncmds > MAX_MACHO_NCMDS {
        return false;
    }
    match 32u64.checked_add(sizeofcmds as u64) {
        Some(end) => end <= file_len,
        None => false,
    }
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let slice = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Parse and bounds-check a thin Mach-O 64-bit little-endian header.
pub fn parse_macho64_header(bytes: &[u8]) -> Result<MachoHeaderSummary, MachoError> {
    if bytes.len() < 32 {
        return Err(MachoError::Truncated);
    }
    let magic = read_u32_le(bytes, 0).ok_or(MachoError::Truncated)?;
    if magic != MH_MAGIC_64 {
        return Err(MachoError::BadMagic);
    }
    let cputype = read_u32_le(bytes, 4).ok_or(MachoError::Truncated)?;
    let arch = match cputype {
        CPU_TYPE_X86_64 => MachoArch::X86_64,
        CPU_TYPE_ARM64 => MachoArch::Arm64,
        _ => return Err(MachoError::UnsupportedCpuType),
    };
    let ncmds = read_u32_le(bytes, 16).ok_or(MachoError::Truncated)?;
    let sizeofcmds = read_u32_le(bytes, 20).ok_or(MachoError::Truncated)?;
    if ncmds == 0 || ncmds > MAX_MACHO_NCMDS {
        return Err(MachoError::InvalidLoadCommands);
    }
    if !macho_cmds_in_bounds(ncmds, sizeofcmds, bytes.len() as u64) {
        return Err(MachoError::LoadCommandsOutOfBounds);
    }
    Ok(MachoHeaderSummary {
        arch,
        ncmds,
        sizeofcmds,
    })
}

/// Runtime capability profile for compiled macOS Chromium/Electron execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DarwinBrowserCapabilities {
    /// Darwin BSD + Mach IPC trap routing ready.
    pub darwin_mach_ipc_ok: bool,
    /// Metal-over-Vulkan translation backend ready.
    pub metal_vulkan_ok: bool,
    /// Same-arch native execution OR ARM64<->x86_64 translation ready.
    pub arch_or_translation_ok: bool,
    /// Browser GPU sandbox IPC isolation active.
    pub gpu_sandbox_ok: bool,
}

/// Pure usability gate for compiled macOS Chromium/Electron apps.
#[must_use]
pub const fn is_macos_browser_usable(caps: DarwinBrowserCapabilities) -> bool {
    caps.darwin_mach_ipc_ok
        && caps.metal_vulkan_ok
        && caps.arch_or_translation_ok
        && caps.gpu_sandbox_ok
}

/// Determine whether a Mach-O target architecture can run on a host arch with
/// optional dynamic binary translation.
#[must_use]
pub const fn arch_compatible(host: MachoArch, target: MachoArch, has_translation: bool) -> bool {
    match (host, target) {
        (MachoArch::X86_64, MachoArch::X86_64) | (MachoArch::Arm64, MachoArch::Arm64) => true,
        _ => has_translation,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_macho(cputype: u32, ncmds: u32, sizeofcmds: u32) -> Vec<u8> {
        let mut buf = vec![0u8; 32 + sizeofcmds as usize];
        buf[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        buf[4..8].copy_from_slice(&cputype.to_le_bytes());
        buf[16..20].copy_from_slice(&ncmds.to_le_bytes());
        buf[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());
        buf
    }

    #[test]
    fn parses_arm64_macho_and_checks_translation() {
        let buf = sample_macho(CPU_TYPE_ARM64, 4, 64);
        let parsed = parse_macho64_header(&buf).unwrap();
        assert_eq!(parsed.arch, MachoArch::Arm64);
        assert_eq!(parsed.ncmds, 4);
        assert!(arch_compatible(MachoArch::Arm64, MachoArch::Arm64, false));
        assert!(!arch_compatible(MachoArch::X86_64, MachoArch::Arm64, false));
        assert!(arch_compatible(MachoArch::X86_64, MachoArch::Arm64, true));
        assert_eq!(
            parse_macho64_header(&sample_macho(0x9999, 1, 8)),
            Err(MachoError::UnsupportedCpuType)
        );
    }
}
