//! Bounds-checked clean-room synthetic PE64 header builder and parser.

use alloc::vec;
use alloc::vec::Vec;

use crate::OracleError;

/// DOS MZ header magic (`"MZ"` little-endian).
pub const PE_DOS_MAGIC: u16 = 0x5A4D;
/// NT PE signature (`"PE\0\0"` little-endian).
pub const PE_NT_SIGNATURE: u32 = 0x0000_4550;
/// COFF machine type for `x86_64` (`IMAGE_FILE_MACHINE_AMD64`).
pub const PE_MACHINE_AMD64: u16 = 0x8664;
/// Optional header magic for PE32+ / PE64 (`0x020B`).
pub const PE64_OPT_MAGIC: u16 = 0x020B;
/// Maximum accepted PE64 buffer length (`16 MiB`).
pub const MAX_PE64_BYTES: usize = 16_777_216;

/// Validated summary fields extracted from a PE64 header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pe64HeaderSummary {
    /// COFF machine identifier (`0x8664`).
    pub machine: u16,
    /// Number of COFF sections declared.
    pub section_count: u16,
    /// Entry-point RVA.
    pub entry_rva: u32,
    /// Preferred image base address.
    pub image_base: u64,
}

fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let s = bytes.get(off..end)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let s = bytes.get(off..end)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(bytes: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    let s = bytes.get(off..end)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

/// Parses and validates a PE64 header fail-closed with zero panics.
pub fn parse_pe64_header(bytes: &[u8]) -> Result<Pe64HeaderSummary, OracleError> {
    if bytes.len() < 0x80 || bytes.len() > MAX_PE64_BYTES {
        return Err(OracleError::InvalidPe64);
    }
    if read_u16_le(bytes, 0) != Some(PE_DOS_MAGIC) {
        return Err(OracleError::InvalidPe64);
    }
    let e_lfanew = read_u32_le(bytes, 0x3C).ok_or(OracleError::InvalidPe64)? as usize;
    if e_lfanew < 0x40 {
        return Err(OracleError::InvalidPe64);
    }
    if read_u32_le(bytes, e_lfanew) != Some(PE_NT_SIGNATURE) {
        return Err(OracleError::InvalidPe64);
    }
    let coff = e_lfanew.checked_add(4).ok_or(OracleError::InvalidPe64)?;
    let machine = read_u16_le(bytes, coff).ok_or(OracleError::InvalidPe64)?;
    if machine != PE_MACHINE_AMD64 {
        return Err(OracleError::InvalidPe64);
    }
    let section_count = read_u16_le(bytes, coff + 2).ok_or(OracleError::InvalidPe64)?;
    let opt_size = read_u16_le(bytes, coff + 16).ok_or(OracleError::InvalidPe64)? as usize;
    if opt_size < 0x70 {
        return Err(OracleError::InvalidPe64);
    }
    let opt = coff.checked_add(20).ok_or(OracleError::InvalidPe64)?;
    let opt_end = opt.checked_add(opt_size).ok_or(OracleError::InvalidPe64)?;
    if opt_end > bytes.len() {
        return Err(OracleError::InvalidPe64);
    }
    if read_u16_le(bytes, opt) != Some(PE64_OPT_MAGIC) {
        return Err(OracleError::InvalidPe64);
    }
    let entry_rva = read_u32_le(bytes, opt + 16).ok_or(OracleError::InvalidPe64)?;
    let image_base = read_u64_le(bytes, opt + 24).ok_or(OracleError::InvalidPe64)?;
    Ok(Pe64HeaderSummary {
        machine,
        section_count,
        entry_rva,
        image_base,
    })
}

/// Builds a minimal deterministic synthetic PE64 image header for Mode-1 tests.
#[must_use]
pub fn build_synthetic_pe64(section_count: u16, entry_rva: u32, image_base: u64) -> Vec<u8> {
    let mut buf = vec![0u8; 0x100];
    buf[0..2].copy_from_slice(&PE_DOS_MAGIC.to_le_bytes());
    buf[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    buf[0x40..0x44].copy_from_slice(&PE_NT_SIGNATURE.to_le_bytes());
    let coff = 0x44;
    buf[coff..coff + 2].copy_from_slice(&PE_MACHINE_AMD64.to_le_bytes());
    buf[coff + 2..coff + 4].copy_from_slice(&section_count.to_le_bytes());
    buf[coff + 16..coff + 18].copy_from_slice(&0x70u16.to_le_bytes());
    let opt = coff + 20;
    buf[opt..opt + 2].copy_from_slice(&PE64_OPT_MAGIC.to_le_bytes());
    buf[opt + 16..opt + 20].copy_from_slice(&entry_rva.to_le_bytes());
    buf[opt + 24..opt + 32].copy_from_slice(&image_base.to_le_bytes());
    buf
}
