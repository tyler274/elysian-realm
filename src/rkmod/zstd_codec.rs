//! Bounded pure-Rust RFC 8878 ZSTD frame header parser and full block decoder
//! (Raw, RLE, and Huffman/FSE Compressed blocks) with XXH64 content-checksum
//! verification for compressed kernel modules (`.ko.zst`).
//!
//! Defends against zip-bomb allocations by enforcing `max_output_bytes` on both
//! `Window_Size`, `Frame_Content_Size`, and decoded block output.

use crate::rkmod::RkmodError;
use crate::rkmod::zstd_compressed::{
    FrameDecodeState, MAX_BLOCK_SIZE, decode_compressed_block, xxh64,
};

/// Standard RFC 8878 ZSTD frame magic (`0xFD2FB528`, little-endian).
pub const ZSTD_FRAME_MAGIC: u32 = 0xFD2F_B528;

/// Parsed RFC 8878 ZSTD frame header metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZstdFrameHeader {
    /// Byte offset where the first ZSTD block header begins.
    pub blocks_offset: usize,
    /// Single-segment flag (`FCS` defines the window directly).
    pub single_segment: bool,
    /// Trailing 32-bit XXH64 content checksum present.
    pub content_checksum: bool,
    /// Optional dictionary ID.
    pub dict_id: Option<u32>,
    /// Decoded window size in bytes (bounded by `max_output_bytes`).
    pub window_size: u64,
    /// Optional exact uncompressed content size.
    pub content_size: Option<u64>,
}

/// Parses and bounds-checks an RFC 8878 ZSTD frame header.
pub fn parse_zstd_frame_header(
    src: &[u8],
    max_output_bytes: usize,
) -> Result<ZstdFrameHeader, RkmodError> {
    if src.len() < 5 {
        return Err(RkmodError::Truncated);
    }
    let magic = u32::from_le_bytes([src[0], src[1], src[2], src[3]]);
    if magic != ZSTD_FRAME_MAGIC {
        return Err(RkmodError::InvalidZstdFrame);
    }
    let fhd = src[4];
    let fcs_flag = (fhd >> 6) & 0x03;
    let single_segment = (fhd & (1 << 5)) != 0;
    // Bit 4 is unused; bit 3 is reserved and must be 0 per RFC 8878 §3.1.1.1.1.
    if (fhd & (1 << 3)) != 0 {
        return Err(RkmodError::InvalidZstdFrame);
    }
    let content_checksum = (fhd & (1 << 2)) != 0;
    let dict_id_flag = fhd & 0x03;

    let mut pos = 5usize;
    let mut window_size = 0u64;
    if !single_segment {
        let &wd = src.get(pos).ok_or(RkmodError::Truncated)?;
        pos += 1;
        let exponent = u32::from(wd >> 3);
        let mantissa = u64::from(wd & 0x07);
        let base_shift = 10u32
            .checked_add(exponent)
            .ok_or(RkmodError::ZstdLimitExceeded)?;
        if base_shift >= 63 {
            return Err(RkmodError::ZstdLimitExceeded);
        }
        let window_base = 1u64 << base_shift;
        let window_add = (window_base >> 3).saturating_mul(mantissa);
        window_size = window_base
            .checked_add(window_add)
            .ok_or(RkmodError::ZstdLimitExceeded)?;
    }

    let dict_id = match dict_id_flag {
        0 => None,
        1 => {
            let &b = src.get(pos).ok_or(RkmodError::Truncated)?;
            pos += 1;
            Some(u32::from(b))
        }
        2 => {
            let end = pos.checked_add(2).ok_or(RkmodError::OutOfBounds)?;
            let b = src.get(pos..end).ok_or(RkmodError::Truncated)?;
            pos = end;
            Some(u32::from(u16::from_le_bytes([b[0], b[1]])))
        }
        3 => {
            let end = pos.checked_add(4).ok_or(RkmodError::OutOfBounds)?;
            let b = src.get(pos..end).ok_or(RkmodError::Truncated)?;
            pos = end;
            Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        }
        _ => unreachable!(),
    };

    let fcs_size = match (fcs_flag, single_segment) {
        (0, false) => 0usize,
        (0, true) => 1usize,
        (1, _) => 2usize,
        (2, _) => 4usize,
        (3, _) => 8usize,
        _ => unreachable!(),
    };
    let content_size = match fcs_size {
        0 => None,
        1 => {
            let &b = src.get(pos).ok_or(RkmodError::Truncated)?;
            pos += 1;
            Some(u64::from(b))
        }
        2 => {
            let end = pos.checked_add(2).ok_or(RkmodError::OutOfBounds)?;
            let b = src.get(pos..end).ok_or(RkmodError::Truncated)?;
            pos = end;
            Some(u64::from(u16::from_le_bytes([b[0], b[1]])) + 256)
        }
        4 => {
            let end = pos.checked_add(4).ok_or(RkmodError::OutOfBounds)?;
            let b = src.get(pos..end).ok_or(RkmodError::Truncated)?;
            pos = end;
            Some(u64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]])))
        }
        8 => {
            let end = pos.checked_add(8).ok_or(RkmodError::OutOfBounds)?;
            let b = src.get(pos..end).ok_or(RkmodError::Truncated)?;
            pos = end;
            Some(u64::from_le_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ]))
        }
        _ => unreachable!(),
    };

    if single_segment {
        window_size = content_size.ok_or(RkmodError::InvalidZstdFrame)?;
    }
    let max_u64 = max_output_bytes as u64;
    if window_size > max_u64 {
        return Err(RkmodError::ZstdLimitExceeded);
    }
    if let Some(cs) = content_size
        && cs > max_u64
    {
        return Err(RkmodError::ZstdLimitExceeded);
    }

    Ok(ZstdFrameHeader {
        blocks_offset: pos,
        single_segment,
        content_checksum,
        dict_id,
        window_size,
        content_size,
    })
}

/// Decodes a bounded RFC 8878 ZSTD frame supporting Raw (`0`), RLE (`1`), and
/// Huffman/FSE Compressed (`2`) blocks, verifying the optional 32-bit XXH64
/// `Content_Checksum` and `Frame_Content_Size`.
pub fn decode_zstd_bounded(src: &[u8], max_output_bytes: usize) -> Result<Vec<u8>, RkmodError> {
    let hdr = parse_zstd_frame_header(src, max_output_bytes)?;
    let mut pos = hdr.blocks_offset;
    let mut out = Vec::new();
    let mut state = FrameDecodeState::new();

    loop {
        let end_hdr = pos.checked_add(3).ok_or(RkmodError::OutOfBounds)?;
        let bh_bytes = src.get(pos..end_hdr).ok_or(RkmodError::Truncated)?;
        pos = end_hdr;

        let bh =
            u32::from(bh_bytes[0]) | (u32::from(bh_bytes[1]) << 8) | (u32::from(bh_bytes[2]) << 16);
        let last_block = (bh & 1) != 0;
        let block_type = (bh >> 1) & 0x03;
        let block_size = (bh >> 3) as usize;

        if block_size > MAX_BLOCK_SIZE {
            return Err(RkmodError::ZstdLimitExceeded);
        }

        match block_type {
            0 => {
                // Raw block: literal bytes.
                let next_out = out
                    .len()
                    .checked_add(block_size)
                    .ok_or(RkmodError::ZstdLimitExceeded)?;
                if next_out > max_output_bytes {
                    return Err(RkmodError::ZstdLimitExceeded);
                }
                let end = pos.checked_add(block_size).ok_or(RkmodError::OutOfBounds)?;
                let payload = src.get(pos..end).ok_or(RkmodError::Truncated)?;
                out.extend_from_slice(payload);
                pos = end;
            }
            1 => {
                // RLE block: repeat single byte `block_size` times.
                let next_out = out
                    .len()
                    .checked_add(block_size)
                    .ok_or(RkmodError::ZstdLimitExceeded)?;
                if next_out > max_output_bytes {
                    return Err(RkmodError::ZstdLimitExceeded);
                }
                let &fill = src.get(pos).ok_or(RkmodError::Truncated)?;
                pos += 1;
                out.resize(next_out, fill);
            }
            2 => {
                // Compressed block: Huffman literals + FSE sequences.
                let end = pos.checked_add(block_size).ok_or(RkmodError::OutOfBounds)?;
                let block = src.get(pos..end).ok_or(RkmodError::Truncated)?;
                decode_compressed_block(block, &mut state, &mut out, max_output_bytes)?;
                pos = end;
            }
            _ => return Err(RkmodError::InvalidZstdFrame),
        }

        if last_block {
            break;
        }
    }

    if hdr.content_checksum {
        let end = pos.checked_add(4).ok_or(RkmodError::OutOfBounds)?;
        let cksum_bytes = src.get(pos..end).ok_or(RkmodError::Truncated)?;
        let stored = u32::from_le_bytes([
            cksum_bytes[0],
            cksum_bytes[1],
            cksum_bytes[2],
            cksum_bytes[3],
        ]);
        let computed = (xxh64(&out, 0) & 0xFFFF_FFFF) as u32;
        if stored != computed {
            return Err(RkmodError::InvalidZstdFrame);
        }
    }
    if let Some(expected) = hdr.content_size
        && out.len() as u64 != expected
    {
        return Err(RkmodError::InvalidZstdFrame);
    }
    Ok(out)
}
