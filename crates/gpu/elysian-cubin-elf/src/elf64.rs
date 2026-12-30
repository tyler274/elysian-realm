// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-safe bounds-checked ELF64 CUBIN (`EM_CUDA = 190`) parser extracting
//! `.text.<kernel>`, `.nv.constant*`, and `.nv.info` EIATTR records (`DAB-1603`).

use alloc::vec::Vec;
use core::str;

use crate::error::CubinError;

/// Standard 4-byte ELF identification magic.
pub const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];

/// `EI_CLASS` value for 64-bit ELF files.
pub const ELF_CLASS_64: u8 = 2;

/// `EI_DATA` value for little-endian ELF files.
pub const ELF_DATA_LSB: u8 = 1;

/// `e_machine` identifier for NVIDIA CUDA CUBIN objects (`EM_CUDA`).
pub const EM_CUDA: u16 = 190;

/// Fixed minimum length of an ELF64 file header.
pub const ELF64_HEADER_LEN: usize = 64;

/// Fixed minimum length of an ELF64 section header.
pub const ELF64_SHDR_LEN: usize = 64;

/// Maximum section headers accepted in one CUBIN image.
pub const MAX_ELF_SECTIONS: usize = 1024;

/// Maximum length of a NUL-terminated section name.
pub const MAX_SECTION_NAME_LEN: usize = 256;

/// Maximum `.nv.info` EIATTR TLV records accepted across one CUBIN image.
pub const MAX_NV_INFO_RECORDS: usize = 4096;

/// `e_flags` mask extracting SM architecture number (low byte convention).
pub const CUBIN_SM_ARCH_MASK: u32 = 0xFF;

/// `.nv.info` record format discriminator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NvInfoFormat {
    /// Zero-value marker (`EIFMT_NVAL = 1`).
    Nval,
    /// Single-byte inline value (`EIFMT_BVAL = 2`).
    Bval,
    /// 16-bit inline value (`EIFMT_HVAL = 3`).
    Hval,
    /// Sized trailing byte payload (`EIFMT_SVAL = 4`).
    Sval,
}

/// One parsed `.nv.info` EIATTR TLV record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvInfoRecord<'a> {
    /// Value encoding format.
    pub format: NvInfoFormat,
    /// Attribute identifier byte (`EIATTR_*`).
    pub attribute: u8,
    /// Inline value (`Bval`/`Hval`) or zero (`Nval`/`Sval`).
    pub value_u16: u16,
    /// Trailing payload bytes (`Sval` only; empty otherwise).
    pub data: &'a [u8],
}

/// One validated ELF64 CUBIN section header and its borrowed body slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CubinSection<'a> {
    /// UTF-8 section name resolved from `.shstrtab`.
    pub name: &'a str,
    /// `sh_type` field.
    pub sh_type: u32,
    /// `sh_flags` field.
    pub sh_flags: u64,
    /// File offset of section contents.
    pub offset: u64,
    /// Section byte size.
    pub size: u64,
    /// Borrowed section contents (empty for `SHT_NOBITS = 8`).
    pub data: &'a [u8],
}

/// Parsed CUBIN module metadata and extracted kernel/constant/info slices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CubinModule<'a> {
    /// SM architecture extracted from `e_flags`.
    pub sm_arch: u32,
    /// Raw ELF64 `e_flags` word.
    pub e_flags: u32,
    /// All validated sections.
    pub sections: Vec<CubinSection<'a>>,
    /// Extracted `.text.<kernel>` code sections `(kernel_name, bytes)`.
    pub text_kernels: Vec<(&'a str, &'a [u8])>,
    /// Extracted `.nv.constant*` constant-bank sections `(section_name, bytes)`.
    pub nv_constants: Vec<(&'a str, &'a [u8])>,
    /// Parsed `.nv.info` and `.nv.info.*` EIATTR records.
    pub nv_info_records: Vec<NvInfoRecord<'a>>,
}

/// Decode an `EIFMT_*` byte into its strongly typed [`NvInfoFormat`].
#[inline]
pub const fn decode_nv_info_format(raw: u8) -> Option<NvInfoFormat> {
    match raw {
        1 => Some(NvInfoFormat::Nval),
        2 => Some(NvInfoFormat::Bval),
        3 => Some(NvInfoFormat::Hval),
        4 => Some(NvInfoFormat::Sval),
        _ => None,
    }
}

fn read_u16_le(data: &[u8], off: usize) -> Result<u16, CubinError> {
    let end = off.checked_add(2).ok_or(CubinError::Truncated)?;
    let s = data.get(off..end).ok_or(CubinError::Truncated)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(data: &[u8], off: usize) -> Result<u32, CubinError> {
    let end = off.checked_add(4).ok_or(CubinError::Truncated)?;
    let s = data.get(off..end).ok_or(CubinError::Truncated)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(data: &[u8], off: usize) -> Result<u64, CubinError> {
    let end = off.checked_add(8).ok_or(CubinError::Truncated)?;
    let s = data.get(off..end).ok_or(CubinError::Truncated)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

/// Parse a sequence of `.nv.info` EIATTR TLV records from `data` into `out`.
pub fn parse_nv_info<'a>(
    data: &'a [u8],
    out: &mut Vec<NvInfoRecord<'a>>,
) -> Result<(), CubinError> {
    let mut pos: usize = 0;
    while pos < data.len() {
        if out.len() >= MAX_NV_INFO_RECORDS {
            return Err(CubinError::InvalidNvInfo);
        }
        let end_hdr = pos.checked_add(4).ok_or(CubinError::InvalidNvInfo)?;
        if end_hdr > data.len() {
            return Err(CubinError::InvalidNvInfo);
        }
        let fmt_raw = data[pos];
        let attribute = data[pos + 1];
        let val_or_len = u16::from_le_bytes([data[pos + 2], data[pos + 3]]);
        pos = end_hdr;

        let format = decode_nv_info_format(fmt_raw).ok_or(CubinError::InvalidNvInfo)?;
        match format {
            NvInfoFormat::Nval => {
                out.push(NvInfoRecord {
                    format,
                    attribute,
                    value_u16: 0,
                    data: &[],
                });
            }
            NvInfoFormat::Bval => {
                out.push(NvInfoRecord {
                    format,
                    attribute,
                    value_u16: (val_or_len & 0x00FF),
                    data: &[],
                });
            }
            NvInfoFormat::Hval => {
                out.push(NvInfoRecord {
                    format,
                    attribute,
                    value_u16: val_or_len,
                    data: &[],
                });
            }
            NvInfoFormat::Sval => {
                let len = val_or_len as usize;
                let end = pos.checked_add(len).ok_or(CubinError::InvalidNvInfo)?;
                let payload = data.get(pos..end).ok_or(CubinError::InvalidNvInfo)?;
                out.push(NvInfoRecord {
                    format,
                    attribute,
                    value_u16: 0,
                    data: payload,
                });
                pos = end;
            }
        }
    }
    Ok(())
}

fn read_cstr_bounded(strtab: &[u8], off: usize) -> Result<&str, CubinError> {
    if off >= strtab.len() {
        return Err(CubinError::InvalidElfSection);
    }
    let rem = &strtab[off..];
    let limit = rem.len().min(MAX_SECTION_NAME_LEN + 1);
    let Some(nul_pos) = rem[..limit].iter().position(|&b| b == 0) else {
        return Err(CubinError::InvalidSectionName);
    };
    if nul_pos > MAX_SECTION_NAME_LEN {
        return Err(CubinError::InvalidSectionName);
    }
    str::from_utf8(&rem[..nul_pos]).map_err(|_| CubinError::InvalidSectionName)
}

/// Parse and validate an ELF64 `EM_CUDA` CUBIN image strictly within `data`.
pub fn parse_cubin_elf64(data: &[u8]) -> Result<CubinModule<'_>, CubinError> {
    if data.len() < ELF64_HEADER_LEN {
        return Err(CubinError::Truncated);
    }
    if data[0..4] != ELF_MAGIC {
        return Err(CubinError::InvalidElfHeader);
    }
    if data[4] != ELF_CLASS_64 || data[5] != ELF_DATA_LSB {
        return Err(CubinError::InvalidElfHeader);
    }
    let e_machine = read_u16_le(data, 18)?;
    if e_machine != EM_CUDA {
        return Err(CubinError::InvalidElfHeader);
    }
    let e_shoff_u64 = read_u64_le(data, 40)?;
    let e_flags = read_u32_le(data, 48)?;
    let e_ehsize = read_u16_le(data, 52)? as usize;
    let e_shentsize = read_u16_le(data, 58)? as usize;
    let e_shnum = read_u16_le(data, 60)? as usize;
    let e_shstrndx = read_u16_le(data, 62)? as usize;

    if e_ehsize < ELF64_HEADER_LEN || e_shentsize < ELF64_SHDR_LEN {
        return Err(CubinError::InvalidElfHeader);
    }
    if e_shnum > MAX_ELF_SECTIONS {
        return Err(CubinError::TooManyElfSections);
    }
    if e_shnum == 0 {
        return Ok(CubinModule {
            sm_arch: e_flags & CUBIN_SM_ARCH_MASK,
            e_flags,
            sections: Vec::new(),
            text_kernels: Vec::new(),
            nv_constants: Vec::new(),
            nv_info_records: Vec::new(),
        });
    }
    if e_shstrndx >= e_shnum {
        return Err(CubinError::InvalidElfSection);
    }

    let shoff = usize::try_from(e_shoff_u64).map_err(|_| CubinError::InvalidElfSection)?;
    let sh_table_len = e_shnum
        .checked_mul(e_shentsize)
        .ok_or(CubinError::InvalidElfSection)?;
    let sh_table_end = shoff
        .checked_add(sh_table_len)
        .ok_or(CubinError::InvalidElfSection)?;
    if sh_table_end > data.len() {
        return Err(CubinError::Truncated);
    }

    let shstr_hdr_off = shoff + e_shstrndx * e_shentsize;
    let shstr_off = usize::try_from(read_u64_le(data, shstr_hdr_off + 24)?)
        .map_err(|_| CubinError::InvalidElfSection)?;
    let shstr_size = usize::try_from(read_u64_le(data, shstr_hdr_off + 32)?)
        .map_err(|_| CubinError::InvalidElfSection)?;
    let shstr_end = shstr_off
        .checked_add(shstr_size)
        .ok_or(CubinError::InvalidElfSection)?;
    let shstrtab = data
        .get(shstr_off..shstr_end)
        .ok_or(CubinError::InvalidElfSection)?;

    let mut sections: Vec<CubinSection<'_>> = Vec::with_capacity(e_shnum);
    let mut text_kernels: Vec<(&str, &[u8])> = Vec::new();
    let mut nv_constants: Vec<(&str, &[u8])> = Vec::new();
    let mut nv_info_records: Vec<NvInfoRecord<'_>> = Vec::new();

    for i in 0..e_shnum {
        let base = shoff + i * e_shentsize;
        let sh_name = read_u32_le(data, base)? as usize;
        let sh_type = read_u32_le(data, base + 4)?;
        let sh_flags = read_u64_le(data, base + 8)?;
        let sh_offset_u64 = read_u64_le(data, base + 24)?;
        let sh_size_u64 = read_u64_le(data, base + 32)?;

        let name = read_cstr_bounded(shstrtab, sh_name)?;
        // SHT_NOBITS (8) consumes no bytes in the file image.
        let body = if sh_type == 8 {
            &[]
        } else {
            let off = usize::try_from(sh_offset_u64).map_err(|_| CubinError::InvalidElfSection)?;
            let sz = usize::try_from(sh_size_u64).map_err(|_| CubinError::InvalidElfSection)?;
            let end = off.checked_add(sz).ok_or(CubinError::InvalidElfSection)?;
            data.get(off..end).ok_or(CubinError::InvalidElfSection)?
        };

        if let Some(kernel_name) = name.strip_prefix(".text.")
            && !kernel_name.is_empty()
        {
            text_kernels.push((kernel_name, body));
        } else if name.starts_with(".nv.constant") {
            nv_constants.push((name, body));
        } else if name == ".nv.info" || name.starts_with(".nv.info.") {
            parse_nv_info(body, &mut nv_info_records)?;
        }

        sections.push(CubinSection {
            name,
            sh_type,
            sh_flags,
            offset: sh_offset_u64,
            size: sh_size_u64,
            data: body,
        });
    }

    Ok(CubinModule {
        sm_arch: e_flags & CUBIN_SM_ARCH_MASK,
        e_flags,
        sections,
        text_kernels,
        nv_constants,
        nv_info_records,
    })
}

#[cfg(test)]
pub(crate) fn build_synthetic_cubin(sm_arch: u32) -> Vec<u8> {
    let shstrtab: &[u8] = b"\0.shstrtab\0.text.vec_add\0.nv.constant0\0.nv.info.vec_add\0";
    let text_bytes: &[u8] = &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    let const_bytes: &[u8] = &[0xAA, 0xBB, 0xCC, 0xDD];
    // EIATTR records: Hval(attr=0x17, val=0x0040), Sval(attr=0x23, len=2, [0x11, 0x22])
    let info_bytes: &[u8] = &[0x03, 0x17, 0x40, 0x00, 0x04, 0x23, 0x02, 0x00, 0x11, 0x22];

    let mut img: Vec<u8> = alloc::vec![0; ELF64_HEADER_LEN];

    let shstr_off = img.len();
    img.extend_from_slice(shstrtab);
    let text_off = img.len();
    img.extend_from_slice(text_bytes);
    let const_off = img.len();
    img.extend_from_slice(const_bytes);
    let info_off = img.len();
    img.extend_from_slice(info_bytes);

    let shoff = img.len();
    let push_shdr = |buf: &mut Vec<u8>, name: u32, sh_type: u32, off: usize, sz: usize| {
        let mut s = [0u8; ELF64_SHDR_LEN];
        s[0..4].copy_from_slice(&name.to_le_bytes());
        s[4..8].copy_from_slice(&sh_type.to_le_bytes());
        s[24..32].copy_from_slice(&(off as u64).to_le_bytes());
        s[32..40].copy_from_slice(&(sz as u64).to_le_bytes());
        buf.extend_from_slice(&s);
    };
    push_shdr(&mut img, 0, 0, 0, 0);
    push_shdr(&mut img, 1, 3, shstr_off, shstrtab.len());
    push_shdr(&mut img, 11, 1, text_off, text_bytes.len());
    push_shdr(&mut img, 25, 1, const_off, const_bytes.len());
    push_shdr(&mut img, 39, 1, info_off, info_bytes.len());

    img[0..4].copy_from_slice(&ELF_MAGIC);
    img[4] = ELF_CLASS_64;
    img[5] = ELF_DATA_LSB;
    img[6] = 1;
    img[18..20].copy_from_slice(&EM_CUDA.to_le_bytes());
    img[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
    img[48..52].copy_from_slice(&sm_arch.to_le_bytes());
    img[52..54].copy_from_slice(&(ELF64_HEADER_LEN as u16).to_le_bytes());
    img[58..60].copy_from_slice(&(ELF64_SHDR_LEN as u16).to_le_bytes());
    img[60..62].copy_from_slice(&5u16.to_le_bytes());
    img[62..64].copy_from_slice(&1u16.to_le_bytes());
    img
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_synthetic_cubin_sections_and_nv_info() {
        let img = build_synthetic_cubin(89);
        let module = parse_cubin_elf64(&img).unwrap();
        assert_eq!(module.sm_arch, 89);
        assert_eq!(module.sections.len(), 5);
        assert_eq!(module.text_kernels.len(), 1);
        assert_eq!(module.text_kernels[0].0, "vec_add");
        assert_eq!(module.nv_constants.len(), 1);
        assert_eq!(module.nv_constants[0].0, ".nv.constant0");
        assert_eq!(module.nv_info_records.len(), 2);
        assert_eq!(module.nv_info_records[0].format, NvInfoFormat::Hval);
        assert_eq!(module.nv_info_records[0].value_u16, 0x0040);
        assert_eq!(module.nv_info_records[1].format, NvInfoFormat::Sval);
        assert_eq!(module.nv_info_records[1].data, &[0x11, 0x22]);
    }

    #[test]
    fn rejects_non_cuda_machine_and_truncated_nv_info() {
        let mut img = build_synthetic_cubin(80);
        img[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        assert_eq!(parse_cubin_elf64(&img), Err(CubinError::InvalidElfHeader));

        let mut out = Vec::new();
        assert_eq!(
            parse_nv_info(&[0x04, 0x10, 0x05, 0x00, 0xAA], &mut out),
            Err(CubinError::InvalidNvInfo)
        );
    }
}
