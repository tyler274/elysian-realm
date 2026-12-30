//! Bounded ELF64 cubin parser extracting `.text.<kernel>` and `.nv.info`
//! sections without allocation or `unsafe` (`CWE-190`/`CWE-787` safe).

/// ELF64 magic bytes (`\x7fELF`).
pub const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];

/// ELF class constant for 64-bit objects.
pub const ELF_CLASS_64: u8 = 2;

/// ELF data encoding constant for little-endian objects.
pub const ELF_DATA_LSB: u8 = 1;

/// ELF machine constant for NVIDIA CUDA (`EM_CUDA`).
pub const EM_CUDA: u16 = 190;

/// Expected ELF64 header size in bytes.
pub const ELF64_EHDR_SIZE: usize = 64;

/// Expected ELF64 section header size in bytes.
pub const ELF64_SHDR_SIZE: usize = 64;

/// Hard upper bound on section headers inspected per cubin.
pub const MAX_ELF_SECTIONS: usize = 1024;

/// Hard upper bound on `.nv.info` TLV entries parsed per pass.
pub const MAX_NVINFO_ATTRS: usize = 256;

/// Parsed section header summary for a cubin ELF object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CubinSection<'a> {
    /// Section name slice from `.shstrtab`.
    pub name: &'a [u8],
    /// Raw section type (`sh_type`).
    pub sh_type: u32,
    /// Raw section byte slice within the cubin.
    pub data: &'a [u8],
}

/// Parsed `.nv.info` attribute record (clean-room TLV summary).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvInfoAttr {
    /// Attribute format byte (`EIFMT_*`).
    pub format: u8,
    /// Attribute kind byte (`EIATTR_*`).
    pub attr: u8,
    /// Inline 16-bit value (`HVAL`) or following payload length (`SVAL`).
    pub value_or_len: u16,
    /// Byte offset of inline/trailing payload inside `.nv.info` (if any).
    pub payload_offset: usize,
}

/// Parsed metadata for a CUDA ELF cubin object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CubinHeader {
    /// Extracted SM version from `e_flags` low byte (e.g. `89` for `sm_89`).
    pub arch_sm: u32,
    /// Number of section headers declared in the ELF header.
    pub shnum: usize,
    /// Offset of the section header table.
    pub shoff: usize,
    /// Index of the section header string table.
    pub shstrndx: usize,
}

/// Fail-closed errors returned by the ELF64 cubin parser.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CubinError {
    /// Input buffer is shorter than the required header or section.
    Truncated,
    /// Input is not a valid 64-bit little-endian ELF object.
    BadElfMagic,
    /// `e_machine` is not [`EM_CUDA`].
    NotCudaMachine,
    /// Header sizes, offsets, or section bounds overflow or exceed input length.
    OutOfBounds,
    /// Cubin declares more than [`MAX_ELF_SECTIONS`] sections.
    TooManySections,
    /// `.shstrtab` index or null-terminated name is malformed.
    InvalidStringTable,
    /// `.text.<kernel>` length is not aligned to 16-byte SASS instruction size.
    MisalignedTextSection,
    /// `.nv.info` TLV record is malformed or exceeds [`MAX_NVINFO_ATTRS`].
    MalformedNvInfo,
}

#[inline]
fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let s = bytes.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let s = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn read_u64_le(bytes: &[u8], off: usize) -> Option<u64> {
    let s = bytes.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

/// Extracts the SM architecture number encoded in the low byte of `e_flags`.
#[inline]
pub const fn extract_sm_version(e_flags: u32) -> u32 {
    e_flags & 0xff
}

/// Parses and validates an ELF64 little-endian CUDA cubin header.
pub fn parse_cubin_header(bytes: &[u8]) -> Result<CubinHeader, CubinError> {
    if bytes.len() < ELF64_EHDR_SIZE {
        return Err(CubinError::Truncated);
    }
    if bytes[0..4] != ELF_MAGIC || bytes[4] != ELF_CLASS_64 || bytes[5] != ELF_DATA_LSB {
        return Err(CubinError::BadElfMagic);
    }
    let e_machine = read_u16_le(bytes, 18).ok_or(CubinError::Truncated)?;
    if e_machine != EM_CUDA {
        return Err(CubinError::NotCudaMachine);
    }
    let e_shoff_u64 = read_u64_le(bytes, 40).ok_or(CubinError::Truncated)?;
    let e_flags = read_u32_le(bytes, 48).ok_or(CubinError::Truncated)?;
    let e_ehsize = read_u16_le(bytes, 52).ok_or(CubinError::Truncated)? as usize;
    let e_shentsize = read_u16_le(bytes, 58).ok_or(CubinError::Truncated)? as usize;
    let e_shnum = read_u16_le(bytes, 60).ok_or(CubinError::Truncated)? as usize;
    let e_shstrndx = read_u16_le(bytes, 62).ok_or(CubinError::Truncated)? as usize;

    if e_ehsize != ELF64_EHDR_SIZE || e_shentsize != ELF64_SHDR_SIZE {
        return Err(CubinError::OutOfBounds);
    }
    if e_shnum == 0 || e_shnum > MAX_ELF_SECTIONS {
        return Err(CubinError::TooManySections);
    }
    if e_shstrndx >= e_shnum {
        return Err(CubinError::InvalidStringTable);
    }
    let shoff = usize::try_from(e_shoff_u64).map_err(|_| CubinError::OutOfBounds)?;
    let table_len = e_shnum
        .checked_mul(ELF64_SHDR_SIZE)
        .ok_or(CubinError::OutOfBounds)?;
    let table_end = shoff
        .checked_add(table_len)
        .ok_or(CubinError::OutOfBounds)?;
    if shoff < ELF64_EHDR_SIZE || table_end > bytes.len() {
        return Err(CubinError::OutOfBounds);
    }

    Ok(CubinHeader {
        arch_sm: extract_sm_version(e_flags),
        shnum: e_shnum,
        shoff,
        shstrndx: e_shstrndx,
    })
}

fn read_shdr_slice(
    bytes: &[u8],
    hdr: &CubinHeader,
    idx: usize,
) -> Result<(u32, u32, usize, usize), CubinError> {
    if idx >= hdr.shnum {
        return Err(CubinError::OutOfBounds);
    }
    let off = idx
        .checked_mul(ELF64_SHDR_SIZE)
        .and_then(|d| hdr.shoff.checked_add(d))
        .ok_or(CubinError::OutOfBounds)?;
    let sh_name = read_u32_le(bytes, off).ok_or(CubinError::Truncated)?;
    let sh_type = read_u32_le(bytes, off + 4).ok_or(CubinError::Truncated)?;
    let sh_offset_u64 = read_u64_le(bytes, off + 24).ok_or(CubinError::Truncated)?;
    let sh_size_u64 = read_u64_le(bytes, off + 32).ok_or(CubinError::Truncated)?;
    let sh_offset = usize::try_from(sh_offset_u64).map_err(|_| CubinError::OutOfBounds)?;
    let sh_size = usize::try_from(sh_size_u64).map_err(|_| CubinError::OutOfBounds)?;
    let sh_end = sh_offset
        .checked_add(sh_size)
        .ok_or(CubinError::OutOfBounds)?;
    if sh_end > bytes.len() {
        return Err(CubinError::OutOfBounds);
    }
    Ok((sh_name, sh_type, sh_offset, sh_size))
}

fn cstr_at(strtab: &[u8], off: usize) -> Result<&[u8], CubinError> {
    let tail = strtab.get(off..).ok_or(CubinError::InvalidStringTable)?;
    let nul = tail
        .iter()
        .position(|&b| b == 0)
        .ok_or(CubinError::InvalidStringTable)?;
    Ok(&tail[..nul])
}

/// Finds the first section whose name matches `target_name` or starts with
/// `target_prefix` (for example `.text.` or `.nv.info`).
pub fn find_section_by_prefix<'a>(
    bytes: &'a [u8],
    hdr: &CubinHeader,
    prefix: &[u8],
) -> Result<Option<CubinSection<'a>>, CubinError> {
    let (_, _, st_off, st_len) = read_shdr_slice(bytes, hdr, hdr.shstrndx)?;
    let strtab = bytes
        .get(st_off..st_off.checked_add(st_len).ok_or(CubinError::OutOfBounds)?)
        .ok_or(CubinError::InvalidStringTable)?;

    for idx in 0..hdr.shnum {
        let (sh_name, sh_type, off, len) = read_shdr_slice(bytes, hdr, idx)?;
        let name = cstr_at(strtab, sh_name as usize)?;
        if name.starts_with(prefix) {
            let end = off.checked_add(len).ok_or(CubinError::OutOfBounds)?;
            let data = bytes.get(off..end).ok_or(CubinError::OutOfBounds)?;
            if prefix == b".text." && !data.len().is_multiple_of(16) {
                return Err(CubinError::MisalignedTextSection);
            }
            return Ok(Some(CubinSection {
                name,
                sh_type,
                data,
            }));
        }
    }
    Ok(None)
}

/// Parses bounded `.nv.info` attribute records into `out`.
///
/// Format encoding:
/// - `0x01` (`NVAL`): 4-byte header only.
/// - `0x02` (`BVAL`): 4-byte header (byte in `value_or_len`).
/// - `0x03` (`HVAL`): 4-byte header (halfword in `value_or_len`).
/// - `0x04` (`SVAL`): 4-byte header followed by `value_or_len` bytes.
pub fn parse_nv_info(data: &[u8], out: &mut [NvInfoAttr]) -> Result<usize, CubinError> {
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos < data.len() {
        if count >= MAX_NVINFO_ATTRS {
            return Err(CubinError::MalformedNvInfo);
        }
        let header = data
            .get(pos..pos.checked_add(4).ok_or(CubinError::MalformedNvInfo)?)
            .ok_or(CubinError::Truncated)?;
        let format = header[0];
        let attr = header[1];
        let value_or_len = u16::from_le_bytes([header[2], header[3]]);
        let payload_offset = pos.checked_add(4).ok_or(CubinError::MalformedNvInfo)?;
        let next_pos = match format {
            0x01..=0x03 => payload_offset,
            0x04 => {
                let end = payload_offset
                    .checked_add(value_or_len as usize)
                    .ok_or(CubinError::MalformedNvInfo)?;
                if end > data.len() {
                    return Err(CubinError::Truncated);
                }
                end
            }
            _ => return Err(CubinError::MalformedNvInfo),
        };
        if count >= out.len() {
            return Err(CubinError::OutOfBounds);
        }
        out[count] = NvInfoAttr {
            format,
            attr,
            value_or_len,
            payload_offset,
        };
        count += 1;
        pos = next_pos;
    }
    Ok(count)
}
