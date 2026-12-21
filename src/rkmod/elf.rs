//! Strict, zero-`unsafe` ELF64 `ET_REL` kernel module parser and `.modinfo` extractor.
//!
//! All section-header table offsets, entry counts, string-table lookups, and
//! section payload spans are verified with checked arithmetic before slicing.

use crate::rkmod::RkmodError;

/// Minimum ELF64 header size (`sizeof(Elf64_Ehdr)`).
pub const ELF64_EHDR_SIZE: usize = 64;
/// Minimum ELF64 section header entry size (`sizeof(Elf64_Shdr)`).
pub const ELF64_SHDR_SIZE: usize = 64;

/// ELF class: 64-bit (`ELFCLASS64`).
pub const ELF_CLASS_64: u8 = 2;
/// ELF data encoding: little-endian (`ELFDATA2LSB`).
pub const ELF_DATA_LSB: u8 = 1;
/// ELF data encoding: big-endian (`ELFDATA2MSB`).
pub const ELF_DATA_MSB: u8 = 2;
/// ELF object type: relocatable (`ET_REL`).
pub const ELF_TYPE_REL: u16 = 1;
/// `EM_X86_64` (`62`).
pub const ELF_MACHINE_X86_64: u16 = 62;
/// `EM_AARCH64` (`183`).
pub const ELF_MACHINE_AARCH64: u16 = 183;
/// `EM_RISCV` (`243`).
pub const ELF_MACHINE_RISCV: u16 = 243;

/// Maximum section header count accepted to bound CPU work on adversarial input.
pub const MAX_SECTION_HEADERS: usize = 4096;

/// Parsed `.modinfo` key=value metadata extracted from a kernel module ELF.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ModInfo {
    /// Module canonical name (`name=`).
    pub name: Option<String>,
    /// Kernel version-magic string (`vermagic=`).
    pub vermagic: Option<String>,
    /// Declared license string (`license=`).
    pub license: Option<String>,
    /// Declared module description (`description=`).
    pub description: Option<String>,
    /// Declared dependencies (`depends=a,b,c`).
    pub depends: Vec<String>,
    /// Declared aliases (`alias=...`).
    pub aliases: Vec<String>,
    /// Declared firmware blobs (`firmware=...`).
    pub firmware: Vec<String>,
}

/// Parsed ELF64 `ET_REL` kernel module header and `.modinfo` metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Elf64Module {
    /// `true` for little-endian, `false` for big-endian.
    pub little_endian: bool,
    /// ELF machine code (`EM_X86_64`, `EM_AARCH64`, or `EM_RISCV`).
    pub machine: u16,
    /// Validated section header count.
    pub section_count: usize,
    /// Byte offset and size of `.modinfo` if present.
    pub modinfo_span: Option<(usize, usize)>,
    /// Extracted `.modinfo` metadata.
    pub modinfo: ModInfo,
}

fn read_u16(buf: &[u8], off: usize, le: bool) -> Result<u16, RkmodError> {
    let end = off.checked_add(2).ok_or(RkmodError::OutOfBounds)?;
    let b = buf.get(off..end).ok_or(RkmodError::Truncated)?;
    let arr = [b[0], b[1]];
    Ok(if le {
        u16::from_le_bytes(arr)
    } else {
        u16::from_be_bytes(arr)
    })
}

fn read_u32(buf: &[u8], off: usize, le: bool) -> Result<u32, RkmodError> {
    let end = off.checked_add(4).ok_or(RkmodError::OutOfBounds)?;
    let b = buf.get(off..end).ok_or(RkmodError::Truncated)?;
    let arr = [b[0], b[1], b[2], b[3]];
    Ok(if le {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    })
}

fn read_u64(buf: &[u8], off: usize, le: bool) -> Result<u64, RkmodError> {
    let end = off.checked_add(8).ok_or(RkmodError::OutOfBounds)?;
    let b = buf.get(off..end).ok_or(RkmodError::Truncated)?;
    let arr = [b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]];
    Ok(if le {
        u64::from_le_bytes(arr)
    } else {
        u64::from_be_bytes(arr)
    })
}

fn read_cstr(table: &[u8], offset: usize) -> Result<&str, RkmodError> {
    let tail = table.get(offset..).ok_or(RkmodError::OutOfBounds)?;
    let nul = tail
        .iter()
        .position(|&b| b == 0)
        .ok_or(RkmodError::InvalidElf)?;
    core::str::from_utf8(&tail[..nul]).map_err(|_| RkmodError::InvalidElf)
}

/// Parses and strictly bounds-checks a relocatable ELF64 kernel module (`.ko`).
pub fn parse_elf64_module(bytes: &[u8]) -> Result<Elf64Module, RkmodError> {
    if bytes.len() < ELF64_EHDR_SIZE {
        return Err(RkmodError::Truncated);
    }
    if bytes[0..4] != [0x7F, b'E', b'L', b'F'] {
        return Err(RkmodError::InvalidElf);
    }
    if bytes[4] != ELF_CLASS_64 {
        return Err(RkmodError::InvalidElf);
    }
    let little_endian = match bytes[5] {
        ELF_DATA_LSB => true,
        ELF_DATA_MSB => false,
        _ => return Err(RkmodError::InvalidElf),
    };
    let e_type = read_u16(bytes, 16, little_endian)?;
    if e_type != ELF_TYPE_REL {
        return Err(RkmodError::NotRelocatable);
    }
    let machine = read_u16(bytes, 18, little_endian)?;
    if !matches!(
        machine,
        ELF_MACHINE_X86_64 | ELF_MACHINE_AARCH64 | ELF_MACHINE_RISCV
    ) {
        return Err(RkmodError::UnsupportedArch);
    }

    let shoff_u64 = read_u64(bytes, 40, little_endian)?;
    let shoff = usize::try_from(shoff_u64).map_err(|_| RkmodError::OutOfBounds)?;
    let shentsize = usize::from(read_u16(bytes, 58, little_endian)?);
    let shnum = usize::from(read_u16(bytes, 60, little_endian)?);
    let shstrndx = usize::from(read_u16(bytes, 62, little_endian)?);

    if shnum == 0 || shnum > MAX_SECTION_HEADERS || shentsize < ELF64_SHDR_SIZE {
        return Err(RkmodError::InvalidElf);
    }
    if shstrndx >= shnum {
        return Err(RkmodError::InvalidElf);
    }

    let table_len = shnum
        .checked_mul(shentsize)
        .ok_or(RkmodError::OutOfBounds)?;
    let table_end = shoff
        .checked_add(table_len)
        .ok_or(RkmodError::OutOfBounds)?;
    if table_end > bytes.len() {
        return Err(RkmodError::OutOfBounds);
    }

    // Validate section header string table first.
    let strtab_hdr = shoff
        .checked_add(
            shstrndx
                .checked_mul(shentsize)
                .ok_or(RkmodError::OutOfBounds)?,
        )
        .ok_or(RkmodError::OutOfBounds)?;
    let strtab_off = usize::try_from(read_u64(bytes, strtab_hdr + 24, little_endian)?)
        .map_err(|_| RkmodError::OutOfBounds)?;
    let strtab_size = usize::try_from(read_u64(bytes, strtab_hdr + 32, little_endian)?)
        .map_err(|_| RkmodError::OutOfBounds)?;
    let strtab_end = strtab_off
        .checked_add(strtab_size)
        .ok_or(RkmodError::OutOfBounds)?;
    let shstrtab = bytes
        .get(strtab_off..strtab_end)
        .ok_or(RkmodError::OutOfBounds)?;

    let mut modinfo_span: Option<(usize, usize)> = None;
    let mut i = 0usize;
    while i < shnum {
        let hdr = shoff
            .checked_add(i.checked_mul(shentsize).ok_or(RkmodError::OutOfBounds)?)
            .ok_or(RkmodError::OutOfBounds)?;
        let sh_name = usize::try_from(read_u32(bytes, hdr, little_endian)?)
            .map_err(|_| RkmodError::OutOfBounds)?;
        let sh_type = read_u32(bytes, hdr + 4, little_endian)?;
        let sh_off = usize::try_from(read_u64(bytes, hdr + 24, little_endian)?)
            .map_err(|_| RkmodError::OutOfBounds)?;
        let sh_size = usize::try_from(read_u64(bytes, hdr + 32, little_endian)?)
            .map_err(|_| RkmodError::OutOfBounds)?;

        // SHT_NOBITS (8) occupies no file bytes; all other sections must be in-bounds.
        if sh_type != 8 {
            let end = sh_off.checked_add(sh_size).ok_or(RkmodError::OutOfBounds)?;
            if end > bytes.len() {
                return Err(RkmodError::OutOfBounds);
            }
        }
        let sec_name = read_cstr(shstrtab, sh_name)?;
        if sec_name == ".modinfo" && sh_type != 8 {
            modinfo_span = Some((sh_off, sh_size));
        }
        i += 1;
    }

    let modinfo = match modinfo_span {
        Some((off, size)) => {
            let end = off.checked_add(size).ok_or(RkmodError::OutOfBounds)?;
            parse_modinfo(&bytes[off..end])?
        }
        None => ModInfo::default(),
    };

    Ok(Elf64Module {
        little_endian,
        machine,
        section_count: shnum,
        modinfo_span,
        modinfo,
    })
}

/// Parses a NUL-separated `.modinfo` section into structured [`ModInfo`].
pub fn parse_modinfo(section: &[u8]) -> Result<ModInfo, RkmodError> {
    let mut info = ModInfo::default();
    for entry in section.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let text = core::str::from_utf8(entry).map_err(|_| RkmodError::InvalidModInfo)?;
        let Some((key, val)) = text.split_once('=') else {
            return Err(RkmodError::InvalidModInfo);
        };
        match key {
            "name" => info.name = Some(String::from(val)),
            "vermagic" => info.vermagic = Some(String::from(val)),
            "license" => info.license = Some(String::from(val)),
            "description" => info.description = Some(String::from(val)),
            "alias" => info.aliases.push(String::from(val)),
            "firmware" => info.firmware.push(String::from(val)),
            "depends" => {
                for dep in val.split(',').filter(|d| !d.is_empty()) {
                    info.depends.push(String::from(dep));
                }
            }
            _ => {}
        }
    }
    Ok(info)
}
