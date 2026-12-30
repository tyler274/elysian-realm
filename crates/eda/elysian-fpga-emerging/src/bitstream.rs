//! Clean-room framed bitstream assembler and fail-closed verifier for emerging
//! FPGA families (`DAB-1447`).
//!
//! Enforces all three fail-closed CRC integrity invariants:
//! 1. Rejects mid-stream `CMD_RCRC` once `IDCODE`, frames, or CRC have been seen.
//! 2. Rejects post-`REG_CRC` trailing `IDCODE`, `FAR`, `FDRI`, `ECC`, or duplicate
//!    `CRC` packets (only `CMD_START` / `CMD_DESYNC` allowed post-CRC).
//! 3. Rejects any register packet with a mismatched payload length
//!    (`TruncatedBitstream`) instead of silently falling through.

use alloc::{vec, vec::Vec};

use elysian_fpga_db::{
    backend::BitstreamReport,
    crc_ecc::{EccStatus, compute_frame_ecc, crc32c_update_packet, verify_frame_ecc},
    fasm::FasmFeature,
    schema::{DeviceSpec, FpgaDbError, MAX_BITSTREAM_BYTES, MAX_FASM_FEATURES},
};

/// Clean-room synchronization word marking start of an emerging FPGA packet stream.
pub const EMERGING_SYNC_WORD: u32 = 0x55AA_9966;
/// Packet header marker bits (`[31:29] == 0b001`).
const PKT_TYPE_MASK: u32 = 0xE000_0000;
const PKT_TYPE_WRITE: u32 = 0x2000_0000;

/// Register: command (`CMD_RCRC`, `CMD_START`, `CMD_DESYNC`).
pub const REG_CMD: u8 = 0x04;
/// Register: target device `IDCODE`.
pub const REG_IDCODE: u8 = 0x0C;
/// Register: Frame Address Register (`FAR`).
pub const REG_FAR: u8 = 0x01;
/// Register: Frame Data Register Input (`FDRI`).
pub const REG_FDRI: u8 = 0x02;
/// Register: Frame ECC syndrome word.
pub const REG_FRAME_ECC: u8 = 0x0D;
/// Register: running CRC-32C check word.
pub const REG_CRC: u8 = 0x00;

/// Command: reset CRC accumulator (strictly forbidden mid-stream).
pub const CMD_RCRC: u32 = 0x0000_0007;
/// Command: begin startup sequence after CRC passes.
pub const CMD_START: u32 = 0x0000_0005;
/// Command: desynchronize configuration engine cleanly.
pub const CMD_DESYNC: u32 = 0x0000_000D;

/// Maximum 32-bit words permitted inside a single packet payload.
const MAX_PACKET_WORDS: usize = 512;

/// Parsed configuration packet view over a 32-bit word stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmergingBitstreamPacket<'a> {
    /// 5-bit target register address.
    pub reg: u8,
    /// Payload words belonging to this packet.
    pub payload: &'a [u32],
}

#[inline]
const fn encode_pkt_header(reg: u8, word_count: usize) -> u32 {
    PKT_TYPE_WRITE | (((reg & 0x1F) as u32) << 13) | ((word_count as u32) & 0x07FF)
}

#[inline]
fn push_pkt(out: &mut Vec<u8>, reg: u8, payload: &[u32]) {
    let hdr = encode_pkt_header(reg, payload.len());
    out.extend_from_slice(&hdr.to_be_bytes());
    for &w in payload {
        out.extend_from_slice(&w.to_be_bytes());
    }
}

/// Checks whether `far` targets a valid, non-protected frame range in `spec`.
fn check_frame_writable(spec: &DeviceSpec, far: u32) -> Result<(), FpgaDbError> {
    for r in &spec.frame_ranges {
        if r.contains(far) {
            return if r.is_static_protected {
                Err(FpgaDbError::ProtectedFrameWrite)
            } else {
                Ok(())
            };
        }
    }
    Err(FpgaDbError::InvalidFrameAddr)
}

/// Extracts `(x, y)` coordinates from a canonical tile identifier ending in `X<x>Y<y>`.
fn parse_tile_xy(tile: &str) -> Result<(u16, u16), FpgaDbError> {
    let x_pos = tile.rfind('X').ok_or(FpgaDbError::UnknownFasmFeature)?;
    let tail = &tile[x_pos + 1..];
    let y_pos = tail.find('Y').ok_or(FpgaDbError::UnknownFasmFeature)?;
    let x = tail[..y_pos]
        .parse::<u16>()
        .map_err(|_| FpgaDbError::UnknownFasmFeature)?;
    let y = tail[y_pos + 1..]
        .parse::<u16>()
        .map_err(|_| FpgaDbError::UnknownFasmFeature)?;
    Ok((x, y))
}

/// Assembles validated FASM features into a CRC-32C + ECC verified bitstream.
pub fn assemble_emerging_bitstream(
    spec: &DeviceSpec,
    features: &[FasmFeature],
) -> Result<Vec<u8>, FpgaDbError> {
    if features.len() > MAX_FASM_FEATURES {
        return Err(FpgaDbError::BitstreamTooLarge);
    }
    let wpf = spec.words_per_frame as usize;
    let frame_bits = wpf.checked_mul(32).ok_or(FpgaDbError::Overflow)?;

    // Build a single writable frame anchored at the first non-protected range.
    let target_far = spec
        .frame_ranges
        .iter()
        .find(|r| !r.is_static_protected)
        .map(|r| r.start_addr)
        .ok_or(FpgaDbError::InvalidDeviceSpec)?;

    let mut frame_words = vec![0u32; wpf];
    // Reserve the final word of the frame for the SEC-DED ECC syndrome.
    let ecc_slot = wpf.checked_sub(1).ok_or(FpgaDbError::InvalidDeviceSpec)?;
    let usable_bits = ecc_slot.checked_mul(32).ok_or(FpgaDbError::Overflow)?;

    for feat in features {
        if feat.width == 0 || feat.width > 64 {
            return Err(FpgaDbError::InvalidBitIndex);
        }
        let (tx, ty) = parse_tile_xy(&feat.tile)?;
        let tile = spec
            .tiles
            .iter()
            .find(|t| t.x == tx && t.y == ty)
            .ok_or(FpgaDbError::UnknownFasmFeature)?;
        check_frame_writable(spec, tile.base_frame_addr)?;
        let base_bit = (tile.bit_offset as usize)
            .checked_add(feat.bit_pos as usize)
            .ok_or(FpgaDbError::Overflow)?;
        let end_bit = base_bit
            .checked_add(feat.width as usize)
            .ok_or(FpgaDbError::Overflow)?;
        if end_bit > frame_bits || end_bit > usable_bits {
            return Err(FpgaDbError::InvalidBitIndex);
        }
        for b in 0..(feat.width as usize) {
            let bit_pos = base_bit + b;
            let word_idx = bit_pos / 32;
            let bit_idx = bit_pos % 32;
            if ((feat.value >> b) & 1) != 0 {
                frame_words[word_idx] |= 1u32 << bit_idx;
            } else {
                frame_words[word_idx] &= !(1u32 << bit_idx);
            }
        }
    }

    let ecc = compute_frame_ecc(&frame_words, Some(ecc_slot));
    frame_words[ecc_slot] = ecc as u32;

    let mut out = Vec::new();
    let mut crc = 0u32;

    out.extend_from_slice(&EMERGING_SYNC_WORD.to_be_bytes());
    push_pkt(&mut out, REG_CMD, &[CMD_RCRC]);
    crc = crc32c_update_packet(crc, REG_CMD, CMD_RCRC);

    push_pkt(&mut out, REG_IDCODE, &[spec.idcode]);
    crc = crc32c_update_packet(crc, REG_IDCODE, spec.idcode);

    push_pkt(&mut out, REG_FAR, &[target_far]);
    crc = crc32c_update_packet(crc, REG_FAR, target_far);

    push_pkt(&mut out, REG_FDRI, &frame_words);
    for &w in &frame_words {
        crc = crc32c_update_packet(crc, REG_FDRI, w);
    }

    push_pkt(&mut out, REG_FRAME_ECC, &[ecc as u32]);
    crc = crc32c_update_packet(crc, REG_FRAME_ECC, ecc as u32);

    push_pkt(&mut out, REG_CRC, &[crc]);
    push_pkt(&mut out, REG_CMD, &[CMD_START]);
    push_pkt(&mut out, REG_CMD, &[CMD_DESYNC]);

    if out.len() > MAX_BITSTREAM_BYTES {
        return Err(FpgaDbError::BitstreamTooLarge);
    }
    Ok(out)
}

/// Strictly verifies sync word, packet framing, exact payload lengths,
/// mid-stream CRC-reset prohibition, post-CRC injection prohibition,
/// `IDCODE`, protected frame ranges, CRC-32C, and frame ECC.
pub fn verify_emerging_bitstream(
    spec: &DeviceSpec,
    bitstream: &[u8],
) -> Result<BitstreamReport, FpgaDbError> {
    if bitstream.len() > MAX_BITSTREAM_BYTES {
        return Err(FpgaDbError::BitstreamTooLarge);
    }
    if bitstream.len() < 4 || !bitstream.len().is_multiple_of(4) {
        return Err(FpgaDbError::TruncatedBitstream);
    }

    let mut words = Vec::with_capacity(bitstream.len() / 4);
    for chunk in bitstream.as_chunks::<4>().0 {
        words.push(u32::from_be_bytes(*chunk));
    }

    let sync_pos = words
        .iter()
        .position(|&w| w == EMERGING_SYNC_WORD)
        .ok_or(FpgaDbError::BadSyncWord)?;
    let mut cursor = sync_pos + 1;

    let wpf = spec.words_per_frame as usize;
    let ecc_slot = wpf.checked_sub(1).ok_or(FpgaDbError::InvalidDeviceSpec)?;

    let mut crc = 0u32;
    let mut saw_idcode = false;
    let mut observed_idcode = 0u32;
    let mut current_far: Option<u32> = None;
    let mut packet_count = 0u32;
    let mut frame_count = 0u32;
    let mut crc_ok = false;
    let mut saw_crc = false;
    let mut ecc_status = EccStatus::Clean;
    let protected_writes_blocked = 0u32;
    let mut last_frame: Option<Vec<u32>> = None;

    while cursor < words.len() {
        let hdr = words[cursor];
        cursor += 1;
        if (hdr & PKT_TYPE_MASK) != PKT_TYPE_WRITE {
            return Err(FpgaDbError::TruncatedBitstream);
        }
        let reg = ((hdr >> 13) & 0x1F) as u8;
        let count = (hdr & 0x07FF) as usize;
        if count == 0 || count > MAX_PACKET_WORDS {
            return Err(FpgaDbError::TruncatedBitstream);
        }
        let end = cursor.checked_add(count).ok_or(FpgaDbError::Overflow)?;
        if end > words.len() {
            return Err(FpgaDbError::TruncatedBitstream);
        }
        let payload = &words[cursor..end];
        cursor = end;
        packet_count = packet_count.saturating_add(1);

        match reg {
            REG_CMD => {
                if payload.len() != 1 {
                    return Err(FpgaDbError::TruncatedBitstream);
                }
                let cmd = payload[0];
                match cmd {
                    CMD_RCRC => {
                        // Invariant 1: prohibit mid-stream CRC wipe.
                        if saw_idcode || frame_count > 0 || saw_crc {
                            return Err(FpgaDbError::CrcMismatch);
                        }
                        crc = crc32c_update_packet(0, REG_CMD, CMD_RCRC);
                    }
                    CMD_START | CMD_DESYNC => {
                        if !saw_crc || !crc_ok {
                            return Err(FpgaDbError::CrcMismatch);
                        }
                    }
                    _ => return Err(FpgaDbError::TruncatedBitstream),
                }
            }
            REG_IDCODE => {
                // Invariant 2 & 3: reject post-CRC injection and malformed length.
                if saw_crc || payload.len() != 1 {
                    return Err(if saw_crc {
                        FpgaDbError::CrcMismatch
                    } else {
                        FpgaDbError::TruncatedBitstream
                    });
                }
                let id = payload[0];
                if (id & spec.idcode_mask) != (spec.idcode & spec.idcode_mask) {
                    return Err(FpgaDbError::BadIdcode);
                }
                saw_idcode = true;
                observed_idcode = id;
                crc = crc32c_update_packet(crc, REG_IDCODE, id);
            }
            REG_FAR => {
                if saw_crc || payload.len() != 1 {
                    return Err(if saw_crc {
                        FpgaDbError::CrcMismatch
                    } else {
                        FpgaDbError::TruncatedBitstream
                    });
                }
                let far = payload[0];
                check_frame_writable(spec, far)?;
                current_far = Some(far);
                crc = crc32c_update_packet(crc, REG_FAR, far);
            }
            REG_FDRI => {
                if saw_crc || !saw_idcode || payload.len() != wpf {
                    return Err(if saw_crc {
                        FpgaDbError::CrcMismatch
                    } else {
                        FpgaDbError::TruncatedBitstream
                    });
                }
                let far = current_far.ok_or(FpgaDbError::InvalidFrameAddr)?;
                check_frame_writable(spec, far)?;
                for &w in payload {
                    crc = crc32c_update_packet(crc, REG_FDRI, w);
                }
                frame_count = frame_count.saturating_add(1);
                last_frame = Some(payload.to_vec());
            }
            REG_FRAME_ECC => {
                if saw_crc || payload.len() != 1 {
                    return Err(if saw_crc {
                        FpgaDbError::CrcMismatch
                    } else {
                        FpgaDbError::TruncatedBitstream
                    });
                }
                let stored = payload[0];
                if let Some(ref frame) = last_frame {
                    let status = verify_frame_ecc(frame, stored as u16, Some(ecc_slot));
                    if matches!(status, EccStatus::UncorrectableDoubleError) {
                        return Err(FpgaDbError::EccUncorrectable);
                    }
                    ecc_status = status;
                }
                crc = crc32c_update_packet(crc, REG_FRAME_ECC, stored);
            }
            REG_CRC => {
                if saw_crc || payload.len() != 1 {
                    return Err(if saw_crc {
                        FpgaDbError::CrcMismatch
                    } else {
                        FpgaDbError::TruncatedBitstream
                    });
                }
                if payload[0] != crc {
                    return Err(FpgaDbError::CrcMismatch);
                }
                saw_crc = true;
                crc_ok = true;
            }
            _ => return Err(FpgaDbError::TruncatedBitstream),
        }
    }

    if !saw_idcode || frame_count == 0 || !saw_crc || !crc_ok {
        return Err(FpgaDbError::CrcMismatch);
    }

    Ok(BitstreamReport {
        observed_idcode,
        packet_count,
        frame_count,
        crc_ok,
        ecc_status,
        protected_writes_blocked,
    })
}
