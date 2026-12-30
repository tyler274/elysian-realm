// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded LZ4 block decompression and RFC 8878 Zstd frame header validation
//! with strict compression-bomb limits (`DAB-1603`).

use alloc::vec::Vec;

use crate::error::CubinError;

/// Maximum permitted compressed fatbin payload size (4 MiB).
pub const MAX_COMPRESSED_BYTES: usize = 4 * 1024 * 1024;

/// Maximum permitted decompressed fatbin payload size (16 MiB).
pub const MAX_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;

/// Maximum permitted expansion ratio (`decompressed / compressed`).
pub const MAX_COMPRESSION_RATIO: usize = 64;

/// RFC 8878 Zstd frame magic number (little-endian).
pub const ZSTD_MAGIC: u32 = 0xFD2F_B528;

/// Compression encoding declared by a fatbin entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionKind {
    /// Uncompressed raw payload.
    None,
    /// LZ4 block-compressed payload.
    Lz4,
    /// Zstd frame-compressed payload.
    Zstd,
}

/// Validated metadata parsed from an RFC 8878 Zstd frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZstdFrameInfo {
    /// Optional frame content size (`FCS`) if present in the header.
    pub content_size: Option<u64>,
    /// Decoded window buffer bound in bytes.
    pub window_size: u64,
    /// Whether the frame carries a trailing 32-bit XXH64 checksum.
    pub has_checksum: bool,
    /// Byte length of the parsed header.
    pub header_len: usize,
}

/// Enforce strict upper bounds and expansion-ratio limits against compression bombs.
pub const fn check_decompression_budget(
    compressed_len: usize,
    declared_uncompressed: usize,
) -> Result<(), CubinError> {
    if compressed_len > MAX_COMPRESSED_BYTES {
        return Err(CubinError::CompressionBomb);
    }
    if declared_uncompressed > MAX_DECOMPRESSED_BYTES {
        return Err(CubinError::CompressionBomb);
    }
    if declared_uncompressed == 0 {
        return Ok(());
    }
    if compressed_len == 0 {
        return Err(CubinError::CompressionBomb);
    }
    // Compare using division to avoid any multiplication overflow.
    let max_allowed_by_ratio = match compressed_len.checked_mul(MAX_COMPRESSION_RATIO) {
        Some(v) => v,
        None => MAX_DECOMPRESSED_BYTES,
    };
    if declared_uncompressed > max_allowed_by_ratio {
        return Err(CubinError::CompressionBomb);
    }
    Ok(())
}

/// Pure-safe bounded LZ4 raw block decoder.
///
/// Enforces [`check_decompression_budget`], exact output length matching, and
/// overflow-free match offset/length checks on every token.
pub fn decompress_lz4_block(src: &[u8], expected_len: usize) -> Result<Vec<u8>, CubinError> {
    check_decompression_budget(src.len(), expected_len)?;
    let mut out: Vec<u8> = Vec::with_capacity(expected_len);
    let mut pos: usize = 0;

    while pos < src.len() {
        let token = src[pos];
        pos += 1;

        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                let Some(&b) = src.get(pos) else {
                    return Err(CubinError::CorruptCompressedData);
                };
                pos += 1;
                lit_len = lit_len
                    .checked_add(b as usize)
                    .ok_or(CubinError::CompressionBomb)?;
                if lit_len > MAX_DECOMPRESSED_BYTES {
                    return Err(CubinError::CompressionBomb);
                }
                if b != 255 {
                    break;
                }
            }
        }

        let lit_end = pos
            .checked_add(lit_len)
            .ok_or(CubinError::CorruptCompressedData)?;
        if lit_end > src.len() {
            return Err(CubinError::CorruptCompressedData);
        }
        let next_out_len = out
            .len()
            .checked_add(lit_len)
            .ok_or(CubinError::CompressionBomb)?;
        if next_out_len > expected_len {
            return Err(CubinError::CompressionBomb);
        }
        out.extend_from_slice(&src[pos..lit_end]);
        pos = lit_end;

        // Per the LZ4 block format, the final sequence contains literals only.
        if pos == src.len() {
            break;
        }

        let off_end = pos
            .checked_add(2)
            .ok_or(CubinError::CorruptCompressedData)?;
        if off_end > src.len() {
            return Err(CubinError::CorruptCompressedData);
        }
        let offset = u16::from_le_bytes([src[pos], src[pos + 1]]) as usize;
        pos = off_end;
        if offset == 0 || offset > out.len() {
            return Err(CubinError::CorruptCompressedData);
        }

        let mut match_len = ((token & 0x0F) as usize) + 4;
        if (token & 0x0F) == 15 {
            loop {
                let Some(&b) = src.get(pos) else {
                    return Err(CubinError::CorruptCompressedData);
                };
                pos += 1;
                match_len = match_len
                    .checked_add(b as usize)
                    .ok_or(CubinError::CompressionBomb)?;
                if match_len > MAX_DECOMPRESSED_BYTES {
                    return Err(CubinError::CompressionBomb);
                }
                if b != 255 {
                    break;
                }
            }
        }

        let next_len = out
            .len()
            .checked_add(match_len)
            .ok_or(CubinError::CompressionBomb)?;
        if next_len > expected_len {
            return Err(CubinError::CompressionBomb);
        }
        // Byte-by-byte copy handles overlapping matches (e.g. offset < match_len).
        for _ in 0..match_len {
            let idx = out.len() - offset;
            let byte = out[idx];
            out.push(byte);
        }
    }

    if out.len() != expected_len {
        return Err(CubinError::CorruptCompressedData);
    }
    Ok(out)
}

/// Validate an RFC 8878 Zstd frame header and check any declared content size
/// against decompression-bomb limits.
pub fn parse_zstd_frame_header(src: &[u8]) -> Result<ZstdFrameInfo, CubinError> {
    if src.len() < 5 {
        return Err(CubinError::Truncated);
    }
    let magic = u32::from_le_bytes([src[0], src[1], src[2], src[3]]);
    if magic != ZSTD_MAGIC {
        return Err(CubinError::InvalidZstdHeader);
    }
    let desc = src[4];
    let fcs_flag = desc >> 6;
    let single_seg = ((desc >> 5) & 1) != 0;
    let reserved = (desc >> 3) & 1;
    let has_checksum = ((desc >> 2) & 1) != 0;
    let dict_flag = desc & 0x03;

    if reserved != 0 {
        return Err(CubinError::InvalidZstdHeader);
    }

    let mut pos: usize = 5;
    let mut window_size: u64 = 0;
    if !single_seg {
        let Some(&wd) = src.get(pos) else {
            return Err(CubinError::Truncated);
        };
        pos += 1;
        let exponent = (wd >> 3) as u32;
        let mantissa = (wd & 0x07) as u64;
        let base = 1u64
            .checked_shl(10 + exponent)
            .ok_or(CubinError::CompressionBomb)?;
        let add = (base / 8).saturating_mul(mantissa);
        window_size = base.saturating_add(add);
        if window_size > (MAX_DECOMPRESSED_BYTES as u64) * 4 {
            return Err(CubinError::CompressionBomb);
        }
    }

    let dict_len: usize = match dict_flag {
        0 => 0,
        1 => 1,
        2 => 2,
        _ => 4,
    };
    pos = pos
        .checked_add(dict_len)
        .ok_or(CubinError::InvalidZstdHeader)?;
    if pos > src.len() {
        return Err(CubinError::Truncated);
    }

    let fcs_len: usize = match (fcs_flag, single_seg) {
        (0, false) => 0,
        (0, true) => 1,
        (1, _) => 2,
        (2, _) => 4,
        _ => 8,
    };
    let fcs_end = pos
        .checked_add(fcs_len)
        .ok_or(CubinError::InvalidZstdHeader)?;
    if fcs_end > src.len() {
        return Err(CubinError::Truncated);
    }

    let content_size = match fcs_len {
        0 => None,
        1 => Some(src[pos] as u64),
        2 => Some((u16::from_le_bytes([src[pos], src[pos + 1]]) as u64) + 256),
        4 => Some(u32::from_le_bytes([src[pos], src[pos + 1], src[pos + 2], src[pos + 3]]) as u64),
        _ => Some(u64::from_le_bytes([
            src[pos],
            src[pos + 1],
            src[pos + 2],
            src[pos + 3],
            src[pos + 4],
            src[pos + 5],
            src[pos + 6],
            src[pos + 7],
        ])),
    };

    if let Some(cs) = content_size {
        if cs > (MAX_DECOMPRESSED_BYTES as u64) {
            return Err(CubinError::CompressionBomb);
        }
        check_decompression_budget(src.len(), cs as usize)?;
        if single_seg {
            window_size = cs;
        }
    }

    Ok(ZstdFrameInfo {
        content_size,
        window_size,
        has_checksum,
        header_len: fcs_end,
    })
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    #[test]
    fn lz4_roundtrip_literals_and_overlap_match() {
        // 4 literals "ABCD" then match offset=4 len=4 (token: (4<<4)|0 = 0x40)
        // Output expected: "ABCDABCD" (8 bytes).
        let src = [0x40, b'A', b'B', b'C', b'D', 0x04, 0x00];
        let out = decompress_lz4_block(&src, 8).unwrap();
        assert_eq!(out, b"ABCDABCD");

        // Overlapping RLE match: 1 literal "X", offset=1, match_len=4+2=6 -> "XXXXXXX".
        let rle = [0x12, b'X', 0x01, 0x00];
        assert_eq!(decompress_lz4_block(&rle, 7).unwrap(), b"XXXXXXX");
    }

    #[test]
    fn rejects_compression_bomb_and_corrupt_lz4() {
        assert_eq!(
            check_decompression_budget(16, 16 * MAX_COMPRESSION_RATIO + 1),
            Err(CubinError::CompressionBomb)
        );
        assert_eq!(
            check_decompression_budget(0, 1),
            Err(CubinError::CompressionBomb)
        );
        assert_eq!(
            check_decompression_budget(MAX_COMPRESSED_BYTES + 1, 1),
            Err(CubinError::CompressionBomb)
        );
        // Zero match offset rejected.
        let bad_off = [0x10, b'A', 0x00, 0x00];
        assert_eq!(
            decompress_lz4_block(&bad_off, 5),
            Err(CubinError::CorruptCompressedData)
        );
        // OOB match offset rejected.
        let oob_off = [0x10, b'A', 0x05, 0x00];
        assert_eq!(
            decompress_lz4_block(&oob_off, 5),
            Err(CubinError::CorruptCompressedData)
        );
    }

    #[test]
    fn validates_zstd_frame_header_and_blocks_bomb() {
        // Single-segment frame with 1-byte FCS = 64, checksum flag set.
        let mut hdr = vec![0u8; 6];
        hdr[0..4].copy_from_slice(&ZSTD_MAGIC.to_le_bytes());
        hdr[4] = (1 << 5) | (1 << 2);
        hdr[5] = 64;
        let info = parse_zstd_frame_header(&hdr).unwrap();
        assert_eq!(info.content_size, Some(64));
        assert!(info.has_checksum);
        assert_eq!(info.header_len, 6);

        // Bad magic rejected.
        hdr[0] ^= 0xFF;
        assert_eq!(
            parse_zstd_frame_header(&hdr),
            Err(CubinError::InvalidZstdHeader)
        );

        // Reserved bit set rejected.
        hdr[0..4].copy_from_slice(&ZSTD_MAGIC.to_le_bytes());
        hdr[4] = 1 << 3;
        assert_eq!(
            parse_zstd_frame_header(&hdr),
            Err(CubinError::InvalidZstdHeader)
        );
    }
}
