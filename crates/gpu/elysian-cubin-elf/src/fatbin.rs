// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounds-checked CUDA fatbin container parser (`0xBA55_ED50`, `DAB-1603`).

use alloc::vec::Vec;

use crate::compress::{
    CompressionKind, check_decompression_budget, decompress_lz4_block, parse_zstd_frame_header,
};
use crate::error::CubinError;

/// Fatbin container magic word (little-endian).
pub const FATBIN_MAGIC: u32 = 0xBA55_ED50;

/// Supported fatbin container format version.
pub const FATBIN_VERSION: u16 = 1;

/// Fixed size of the fatbin container header in bytes.
pub const FATBIN_HEADER_LEN: usize = 16;

/// Minimum size of a fatbin entry header in bytes.
pub const FATBIN_ENTRY_MIN_HEADER_LEN: usize = 64;

/// Maximum number of entries accepted inside one fatbin container.
pub const MAX_FATBIN_ENTRIES: usize = 128;

/// Entry kind value for PTX text payloads.
pub const FATBIN_KIND_PTX: u16 = 1;

/// Entry kind value for ELF64 CUBIN payloads.
pub const FATBIN_KIND_ELF: u16 = 2;

/// Entry kind value for LTO-IR payloads.
pub const FATBIN_KIND_LTO: u16 = 4;

/// Entry flag indicating 64-bit addressing.
pub const FATBIN_FLAG_64BIT: u32 = 0x0000_0001;

/// Entry flag indicating LZ4 block compression.
pub const FATBIN_FLAG_COMPRESSED_LZ4: u32 = 0x0000_2000;

/// Entry flag indicating Zstd frame compression.
pub const FATBIN_FLAG_COMPRESSED_ZSTD: u32 = 0x0000_8000;

/// Payload classification inside a fatbin container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FatbinKind {
    /// PTX virtual ISA payload.
    Ptx,
    /// Compiled ELF64 CUBIN payload.
    Elf,
    /// Link-time optimization payload.
    Lto,
    /// Unrecognized entry kind.
    Unknown(u16),
}

/// One validated fatbin entry borrowing directly from the input container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FatbinEntry<'a> {
    /// Entry payload kind.
    pub kind: FatbinKind,
    /// Target SM architecture number (e.g. `80`, `89`, `90`).
    pub sm_arch: u32,
    /// Whether the entry targets 64-bit pointers.
    pub is_64bit: bool,
    /// Detected compression mode.
    pub compression: CompressionKind,
    /// Raw entry flags bitmask.
    pub flags: u32,
    /// Declared uncompressed byte length (`0` when uncompressed).
    pub uncompressed_size: u64,
    /// Raw (possibly compressed) payload slice.
    pub payload: &'a [u8],
}

impl<'a> FatbinEntry<'a> {
    /// Return the decoded payload bytes, validating compression-bomb limits.
    ///
    /// Zstd frames have their RFC 8878 header validated before returning
    /// [`CubinError::UnsupportedCompression`].
    pub fn decode_payload(&self) -> Result<Vec<u8>, CubinError> {
        match self.compression {
            CompressionKind::None => Ok(self.payload.to_vec()),
            CompressionKind::Lz4 => {
                let expected = usize::try_from(self.uncompressed_size)
                    .map_err(|_| CubinError::CompressionBomb)?;
                decompress_lz4_block(self.payload, expected)
            }
            CompressionKind::Zstd => {
                let _ = parse_zstd_frame_header(self.payload)?;
                Err(CubinError::UnsupportedCompression)
            }
        }
    }
}

/// Parsed fatbin container with validated entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FatbinContainer<'a> {
    /// Container format version.
    pub version: u16,
    /// Parsed entry descriptors.
    pub entries: Vec<FatbinEntry<'a>>,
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

/// Parse a fatbin container header and all contained entry descriptors strictly
/// within `data` bounds.
pub fn parse_fatbin(data: &[u8]) -> Result<FatbinContainer<'_>, CubinError> {
    if data.len() < FATBIN_HEADER_LEN {
        return Err(CubinError::Truncated);
    }
    let magic = read_u32_le(data, 0)?;
    if magic != FATBIN_MAGIC {
        return Err(CubinError::InvalidFatbinHeader);
    }
    let version = read_u16_le(data, 4)?;
    if version != FATBIN_VERSION {
        return Err(CubinError::InvalidFatbinHeader);
    }
    let header_size = read_u16_le(data, 6)? as usize;
    if header_size < FATBIN_HEADER_LEN || header_size > data.len() {
        return Err(CubinError::InvalidFatbinHeader);
    }
    let fatbin_size_u64 = read_u64_le(data, 8)?;
    let fatbin_size = usize::try_from(fatbin_size_u64).map_err(|_| CubinError::Truncated)?;
    let container_end = header_size
        .checked_add(fatbin_size)
        .ok_or(CubinError::Truncated)?;
    if container_end > data.len() {
        return Err(CubinError::Truncated);
    }

    let mut entries: Vec<FatbinEntry<'_>> = Vec::new();
    let mut pos = header_size;

    while pos < container_end {
        if entries.len() >= MAX_FATBIN_ENTRIES {
            return Err(CubinError::TooManyFatbinEntries);
        }
        if container_end - pos < FATBIN_ENTRY_MIN_HEADER_LEN {
            return Err(CubinError::Truncated);
        }
        let kind_raw = read_u16_le(data, pos)?;
        let entry_hdr_len = read_u32_le(data, pos + 4)? as usize;
        if entry_hdr_len < FATBIN_ENTRY_MIN_HEADER_LEN || entry_hdr_len > (container_end - pos) {
            return Err(CubinError::InvalidFatbinHeader);
        }
        let padded_payload_u64 = read_u64_le(data, pos + 8)?;
        let padded_payload_len =
            usize::try_from(padded_payload_u64).map_err(|_| CubinError::Truncated)?;
        let compressed_size = read_u32_le(data, pos + 16)? as usize;
        let sm_arch = read_u32_le(data, pos + 28)?;
        let flags = read_u32_le(data, pos + 40)?;
        let uncompressed_size = read_u64_le(data, pos + 56)?;

        let payload_start = pos
            .checked_add(entry_hdr_len)
            .ok_or(CubinError::Truncated)?;
        let entry_end = payload_start
            .checked_add(padded_payload_len)
            .ok_or(CubinError::Truncated)?;
        if entry_end > container_end {
            return Err(CubinError::Truncated);
        }

        let is_lz4 = (flags & FATBIN_FLAG_COMPRESSED_LZ4) != 0;
        let is_zstd = (flags & FATBIN_FLAG_COMPRESSED_ZSTD) != 0;
        if is_lz4 && is_zstd {
            return Err(CubinError::InvalidCompressionFlags);
        }

        let compression = if is_lz4 {
            CompressionKind::Lz4
        } else if is_zstd {
            CompressionKind::Zstd
        } else {
            CompressionKind::None
        };

        let active_len = match compression {
            CompressionKind::None => padded_payload_len,
            CompressionKind::Lz4 | CompressionKind::Zstd => {
                if compressed_size == 0 || compressed_size > padded_payload_len {
                    return Err(CubinError::CorruptCompressedData);
                }
                let uncomp_usize =
                    usize::try_from(uncompressed_size).map_err(|_| CubinError::CompressionBomb)?;
                check_decompression_budget(compressed_size, uncomp_usize)?;
                compressed_size
            }
        };

        let payload_end = payload_start
            .checked_add(active_len)
            .ok_or(CubinError::Truncated)?;
        let payload = &data[payload_start..payload_end];

        let kind = match kind_raw {
            FATBIN_KIND_PTX => FatbinKind::Ptx,
            FATBIN_KIND_ELF => FatbinKind::Elf,
            FATBIN_KIND_LTO => FatbinKind::Lto,
            other => FatbinKind::Unknown(other),
        };

        entries.push(FatbinEntry {
            kind,
            sm_arch,
            is_64bit: (flags & FATBIN_FLAG_64BIT) != 0,
            compression,
            flags,
            uncompressed_size,
            payload,
        });

        pos = entry_end;
    }

    Ok(FatbinContainer { version, entries })
}

#[cfg(test)]
pub(crate) fn build_synthetic_fatbin(entries: &[(u16, u32, u32, u64, &[u8])]) -> Vec<u8> {
    let mut body: Vec<u8> = Vec::new();
    for &(kind, sm_arch, flags, uncomp_size, payload) in entries {
        let mut hdr = [0u8; FATBIN_ENTRY_MIN_HEADER_LEN];
        hdr[0..2].copy_from_slice(&kind.to_le_bytes());
        hdr[4..8].copy_from_slice(&(FATBIN_ENTRY_MIN_HEADER_LEN as u32).to_le_bytes());
        hdr[8..16].copy_from_slice(&(payload.len() as u64).to_le_bytes());
        hdr[16..20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        hdr[28..32].copy_from_slice(&sm_arch.to_le_bytes());
        hdr[40..44].copy_from_slice(&flags.to_le_bytes());
        hdr[56..64].copy_from_slice(&uncomp_size.to_le_bytes());
        body.extend_from_slice(&hdr);
        body.extend_from_slice(payload);
    }
    let mut out: Vec<u8> = Vec::with_capacity(FATBIN_HEADER_LEN + body.len());
    out.extend_from_slice(&FATBIN_MAGIC.to_le_bytes());
    out.extend_from_slice(&FATBIN_VERSION.to_le_bytes());
    out.extend_from_slice(&(FATBIN_HEADER_LEN as u16).to_le_bytes());
    out.extend_from_slice(&(body.len() as u64).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ptx_and_lz4_entries() {
        let ptx = b".version 8.0\n.target sm_89\n";
        let lz4_payload = [0x40, b'A', b'B', b'C', b'D', 0x04, 0x00];
        let fb = build_synthetic_fatbin(&[
            (FATBIN_KIND_PTX, 89, FATBIN_FLAG_64BIT, 0, ptx),
            (
                FATBIN_KIND_ELF,
                89,
                FATBIN_FLAG_64BIT | FATBIN_FLAG_COMPRESSED_LZ4,
                8,
                &lz4_payload,
            ),
        ]);
        let parsed = parse_fatbin(&fb).unwrap();
        assert_eq!(parsed.version, FATBIN_VERSION);
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.entries[0].kind, FatbinKind::Ptx);
        assert_eq!(parsed.entries[0].sm_arch, 89);
        assert_eq!(parsed.entries[0].decode_payload().unwrap(), ptx);
        assert_eq!(parsed.entries[1].kind, FatbinKind::Elf);
        assert_eq!(parsed.entries[1].decode_payload().unwrap(), b"ABCDABCD");
    }

    #[test]
    fn rejects_bad_magic_conflicting_flags_and_bomb() {
        let mut fb = build_synthetic_fatbin(&[(FATBIN_KIND_PTX, 80, FATBIN_FLAG_64BIT, 0, b"x")]);
        fb[0] ^= 1;
        assert_eq!(parse_fatbin(&fb), Err(CubinError::InvalidFatbinHeader));

        let conflict = build_synthetic_fatbin(&[(
            FATBIN_KIND_ELF,
            80,
            FATBIN_FLAG_COMPRESSED_LZ4 | FATBIN_FLAG_COMPRESSED_ZSTD,
            8,
            b"1234",
        )]);
        assert_eq!(
            parse_fatbin(&conflict),
            Err(CubinError::InvalidCompressionFlags)
        );

        let bomb = build_synthetic_fatbin(&[(
            FATBIN_KIND_ELF,
            80,
            FATBIN_FLAG_COMPRESSED_LZ4,
            10_000_000,
            b"tiny",
        )]);
        assert_eq!(parse_fatbin(&bomb), Err(CubinError::CompressionBomb));
    }
}
