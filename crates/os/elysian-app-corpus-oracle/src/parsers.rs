//! Deterministic, overflow-safe Mode 1 binary parsers for ELF64, PE64, and
//! Mach-O 64 / Fat32 with strict W^X segment/section validation.

use crate::CorpusError;

/// ELF `e_machine` for `x86_64`.
pub const ELF_MACHINE_X86_64: u16 = 62;
/// ELF `e_machine` for `aarch64`.
pub const ELF_MACHINE_AARCH64: u16 = 183;
/// Maximum ELF64 program headers accepted.
pub const MAX_ELF_PHDRS: usize = 64;

/// PE COFF machine identifier for `x86_64`.
pub const PE_MACHINE_AMD64: u16 = 0x8664;
/// PE COFF machine identifier for `arm64`.
pub const PE_MACHINE_ARM64: u16 = 0xAA64;
/// Maximum PE64 sections accepted.
pub const MAX_PE_SECTIONS: usize = 64;

/// Mach-O 64-bit little-endian magic.
pub const MH_MAGIC_64: u32 = 0xFEED_FACF;
/// Mach-O Fat32 big-endian magic.
pub const FAT_MAGIC: u32 = 0xCAFE_BABE;
/// Maximum Fat32 slices accepted.
pub const MAX_FAT_SLICES: usize = 8;
/// Maximum Mach-O load commands accepted.
pub const MAX_MACHO_CMDS: u32 = 128;
/// Maximum Mach-O `sizeofcmds` bytes accepted.
pub const MAX_SIZEOFCMDS: u32 = 65_536;

/// Identified cross-OS binary format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinaryFormat {
    /// Linux ELF64 executable or shared object.
    Elf64,
    /// Windows PE32+ (64-bit) image.
    Pe64,
    /// macOS thin 64-bit Mach-O image.
    Macho64,
    /// macOS Universal/Fat32 archive.
    MachoFat32,
}

/// Validated summary extracted by Mode 1 parsers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedBinary {
    /// Detected container format.
    pub format: BinaryFormat,
    /// Whether target CPU is `x86_64` (false denotes `aarch64`/`arm64`).
    pub is_x86_64: bool,
    /// Number of segments, sections, or Fat slices validated.
    pub region_count: usize,
    /// Whether dynamic interpreter or fixups metadata was detected.
    pub has_dynamic_link: bool,
}

/// Parses and W^X-validates a 64-bit little-endian ELF image.
pub fn parse_elf64(bytes: &[u8]) -> Result<ParsedBinary, CorpusError> {
    if bytes.len() < 64 {
        return Err(CorpusError::Truncated);
    }
    if &bytes[0..4] != b"\x7fELF" || bytes[4] != 2 || bytes[5] != 1 {
        return Err(CorpusError::BadMagic);
    }
    let machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    let is_x86_64 = match machine {
        ELF_MACHINE_X86_64 => true,
        ELF_MACHINE_AARCH64 => false,
        _ => return Err(CorpusError::UnsupportedArch),
    };
    let e_phoff = u64::from_le_bytes([
        bytes[32], bytes[33], bytes[34], bytes[35], bytes[36], bytes[37], bytes[38], bytes[39],
    ]) as usize;
    let e_phentsize = u16::from_le_bytes([bytes[54], bytes[55]]) as usize;
    let e_phnum = u16::from_le_bytes([bytes[56], bytes[57]]) as usize;

    if e_phnum > MAX_ELF_PHDRS || (e_phnum > 0 && e_phentsize < 56) {
        return Err(CorpusError::LimitExceeded);
    }
    let table_size = e_phnum
        .checked_mul(e_phentsize)
        .ok_or(CorpusError::InvalidBounds)?;
    let table_end = e_phoff
        .checked_add(table_size)
        .ok_or(CorpusError::InvalidBounds)?;
    if table_end > bytes.len() {
        return Err(CorpusError::InvalidBounds);
    }

    let mut has_dynamic_link = false;
    for i in 0..e_phnum {
        let off = e_phoff + i * e_phentsize;
        let p_type =
            u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        let p_flags = u32::from_le_bytes([
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ]);
        // PT_LOAD = 1: reject PF_W (2) | PF_X (1).
        if p_type == 1 && (p_flags & 0x3) == 0x3 {
            return Err(CorpusError::WxViolation);
        }
        // PT_DYNAMIC = 2, PT_INTERP = 3.
        if p_type == 2 || p_type == 3 {
            has_dynamic_link = true;
        }
    }

    Ok(ParsedBinary {
        format: BinaryFormat::Elf64,
        is_x86_64,
        region_count: e_phnum,
        has_dynamic_link,
    })
}

/// Parses and W^X-validates a Windows PE32+ (64-bit) image.
pub fn parse_pe64(bytes: &[u8]) -> Result<ParsedBinary, CorpusError> {
    if bytes.len() < 64 || &bytes[0..2] != b"MZ" {
        return Err(CorpusError::BadMagic);
    }
    let pe_off = u32::from_le_bytes([bytes[60], bytes[61], bytes[62], bytes[63]]) as usize;
    let coff_end = pe_off.checked_add(24).ok_or(CorpusError::InvalidBounds)?;
    if coff_end > bytes.len() {
        return Err(CorpusError::Truncated);
    }
    if &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
        return Err(CorpusError::BadMagic);
    }
    let machine = u16::from_le_bytes([bytes[pe_off + 4], bytes[pe_off + 5]]);
    let is_x86_64 = match machine {
        PE_MACHINE_AMD64 => true,
        PE_MACHINE_ARM64 => false,
        _ => return Err(CorpusError::UnsupportedArch),
    };
    let num_sections = u16::from_le_bytes([bytes[pe_off + 6], bytes[pe_off + 7]]) as usize;
    let opt_size = u16::from_le_bytes([bytes[pe_off + 20], bytes[pe_off + 21]]) as usize;
    if num_sections > MAX_PE_SECTIONS || opt_size < 2 {
        return Err(CorpusError::LimitExceeded);
    }
    let opt_end = coff_end
        .checked_add(opt_size)
        .ok_or(CorpusError::InvalidBounds)?;
    if opt_end > bytes.len() {
        return Err(CorpusError::Truncated);
    }
    let opt_magic = u16::from_le_bytes([bytes[coff_end], bytes[coff_end + 1]]);
    if opt_magic != 0x020B {
        return Err(CorpusError::BadMagic);
    }
    let sec_size = num_sections
        .checked_mul(40)
        .ok_or(CorpusError::InvalidBounds)?;
    let sec_end = opt_end
        .checked_add(sec_size)
        .ok_or(CorpusError::InvalidBounds)?;
    if sec_end > bytes.len() {
        return Err(CorpusError::InvalidBounds);
    }

    for i in 0..num_sections {
        let off = opt_end + i * 40;
        let chars = u32::from_le_bytes([
            bytes[off + 36],
            bytes[off + 37],
            bytes[off + 38],
            bytes[off + 39],
        ]);
        // Reject simultaneous IMAGE_SCN_MEM_EXECUTE (0x2000_0000) and WRITE (0x8000_0000).
        if (chars & 0xA000_0000) == 0xA000_0000 {
            return Err(CorpusError::WxViolation);
        }
    }

    Ok(ParsedBinary {
        format: BinaryFormat::Pe64,
        is_x86_64,
        region_count: num_sections,
        has_dynamic_link: true,
    })
}

/// Parses and W^X-validates a thin 64-bit Mach-O or Fat32 Universal image.
pub fn parse_macho_or_fat(bytes: &[u8]) -> Result<ParsedBinary, CorpusError> {
    if bytes.len() < 8 {
        return Err(CorpusError::Truncated);
    }
    let be_magic = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if be_magic == FAT_MAGIC {
        let nfat = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
        if nfat == 0 || nfat > MAX_FAT_SLICES {
            return Err(CorpusError::LimitExceeded);
        }
        let table_end = nfat
            .checked_mul(20)
            .and_then(|n| n.checked_add(8))
            .ok_or(CorpusError::InvalidBounds)?;
        if table_end > bytes.len() {
            return Err(CorpusError::Truncated);
        }
        let mut saw_x86_64 = false;
        for i in 0..nfat {
            let base = 8 + i * 20;
            let cpu = u32::from_be_bytes([
                bytes[base],
                bytes[base + 1],
                bytes[base + 2],
                bytes[base + 3],
            ]);
            match cpu {
                0x0100_0007 => saw_x86_64 = true,
                0x0100_000C => {}
                _ => return Err(CorpusError::UnsupportedArch),
            }
            let off = u32::from_be_bytes([
                bytes[base + 8],
                bytes[base + 9],
                bytes[base + 10],
                bytes[base + 11],
            ]) as usize;
            let sz = u32::from_be_bytes([
                bytes[base + 12],
                bytes[base + 13],
                bytes[base + 14],
                bytes[base + 15],
            ]) as usize;
            let end = off.checked_add(sz).ok_or(CorpusError::InvalidBounds)?;
            if sz == 0 || off < table_end || end > bytes.len() {
                return Err(CorpusError::InvalidBounds);
            }
        }
        return Ok(ParsedBinary {
            format: BinaryFormat::MachoFat32,
            is_x86_64: saw_x86_64,
            region_count: nfat,
            has_dynamic_link: true,
        });
    }

    if bytes.len() < 32 {
        return Err(CorpusError::Truncated);
    }
    let le_magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if le_magic != MH_MAGIC_64 {
        return Err(CorpusError::BadMagic);
    }
    let cpu = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let is_x86_64 = match cpu {
        0x0100_0007 => true,
        0x0100_000C => false,
        _ => return Err(CorpusError::UnsupportedArch),
    };
    let ncmds = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let sizeofcmds = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    if ncmds > MAX_MACHO_CMDS || sizeofcmds > MAX_SIZEOFCMDS {
        return Err(CorpusError::LimitExceeded);
    }
    let cmds_end = 32usize
        .checked_add(sizeofcmds as usize)
        .ok_or(CorpusError::InvalidBounds)?;
    if cmds_end > bytes.len() {
        return Err(CorpusError::Truncated);
    }

    let mut cursor = 32usize;
    let mut segments = 0usize;
    let mut has_dynamic_link = false;
    for _ in 0..ncmds {
        if cursor + 8 > cmds_end {
            return Err(CorpusError::InvalidBounds);
        }
        let cmd = u32::from_le_bytes([
            bytes[cursor],
            bytes[cursor + 1],
            bytes[cursor + 2],
            bytes[cursor + 3],
        ]);
        let cmdsize = u32::from_le_bytes([
            bytes[cursor + 4],
            bytes[cursor + 5],
            bytes[cursor + 6],
            bytes[cursor + 7],
        ]) as usize;
        if cmdsize < 8 {
            return Err(CorpusError::InvalidBounds);
        }
        let next = cursor
            .checked_add(cmdsize)
            .ok_or(CorpusError::InvalidBounds)?;
        if next > cmds_end {
            return Err(CorpusError::InvalidBounds);
        }
        if cmd == 0x19 {
            if cmdsize < 72 {
                return Err(CorpusError::InvalidBounds);
            }
            let maxprot = u32::from_le_bytes([
                bytes[cursor + 56],
                bytes[cursor + 57],
                bytes[cursor + 58],
                bytes[cursor + 59],
            ]);
            let initprot = u32::from_le_bytes([
                bytes[cursor + 60],
                bytes[cursor + 61],
                bytes[cursor + 62],
                bytes[cursor + 63],
            ]);
            // Reject simultaneous WRITE (2) | EXECUTE (4).
            if (initprot & 6) == 6 || (maxprot & 6) == 6 {
                return Err(CorpusError::WxViolation);
            }
            segments += 1;
        } else if cmd == 0x8000_0034 {
            has_dynamic_link = true;
        }
        cursor = next;
    }

    Ok(ParsedBinary {
        format: BinaryFormat::Macho64,
        is_x86_64,
        region_count: segments,
        has_dynamic_link,
    })
}
