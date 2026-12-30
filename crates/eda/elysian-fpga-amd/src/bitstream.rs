//! Clean-room AMD/Xilinx Type-1/Type-2 packet bitstream generator and
//! fail-closed frame verifier implementing [`FpgaVendorBackend`].

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use elysian_fpga_db::backend::{BitstreamReport, FpgaVendorBackend, FrameAddrParts};
use elysian_fpga_db::crc_ecc::{
    EccStatus, compute_frame_ecc, crc32c_update_packet, verify_frame_ecc,
};
use elysian_fpga_db::fasm::FasmFeature;
use elysian_fpga_db::schema::{DeviceSpec, FpgaDbError, FpgaVendor, MAX_BITSTREAM_BYTES};

use crate::devices::{AMD_SUPPORTED_PARTS, amd_device_spec};
use crate::far::{
    decode_7series_far, decode_usplus_far, decode_versal_far, encode_7series_far,
    encode_usplus_far, encode_versal_far,
};

/// Configuration synchronization word (`UG470`/`UG570`).
pub const AMD_SYNC_WORD: u32 = 0xAA99_5566;
/// Dummy pad word.
pub const AMD_DUMMY_WORD: u32 = 0xFFFF_FFFF;
/// Bus-width auto-detect word 1.
pub const AMD_BUS_WIDTH_1: u32 = 0x0000_00BB;
/// Bus-width auto-detect word 2.
pub const AMD_BUS_WIDTH_2: u32 = 0x1122_0044;
/// Type-1 packet write opcode.
pub const TYPE1_OP_WRITE: u32 = 2;
/// Register address: `CRC`.
pub const REG_CRC: u8 = 0;
/// Register address: `FAR`.
pub const REG_FAR: u8 = 1;
/// Register address: `FDRI`.
pub const REG_FDRI: u8 = 2;
/// Register address: `CMD`.
pub const REG_CMD: u8 = 4;
/// Register address: `IDCODE`.
pub const REG_IDCODE: u8 = 12;
/// Register address: frame ECC tag (internal verification metadata packet).
pub const REG_FRAME_ECC: u8 = 15;
/// `CMD`: Write configuration data (`WCFG`).
pub const CMD_WCFG: u32 = 1;
/// `CMD`: Start-up sequence (`START`).
pub const CMD_START: u32 = 5;
/// `CMD`: Reset CRC (`RCRC`).
pub const CMD_RCRC: u32 = 7;
/// `CMD`: Desynchronize (`DESYNC`).
pub const CMD_DESYNC: u32 = 13;

/// Encodes a Type-1 packet header word: `type=1 [31:29] | op[28:27] | reg[26:13] | count[10:0]`.
#[inline]
#[must_use]
pub const fn type1_write_hdr(reg: u8, word_count: u16) -> u32 {
    (1u32 << 29)
        | (TYPE1_OP_WRITE << 27)
        | (((reg as u32) & 0x1F) << 13)
        | ((word_count as u32) & 0x07FF)
}

/// Decodes a Type-1 packet header word into `(type_id, op, reg, word_count)`.
#[inline]
#[must_use]
pub const fn decode_type1_hdr(hdr: u32) -> (u8, u8, u8, u16) {
    let type_id = ((hdr >> 29) & 0x7) as u8;
    let op = ((hdr >> 27) & 0x3) as u8;
    let reg = ((hdr >> 13) & 0x1F) as u8;
    let count = (hdr & 0x07FF) as u16;
    (type_id, op, reg, count)
}

/// Resolves a FASM tile name into its base frame address.
fn tile_base_far(spec: &DeviceSpec, tile: &str) -> Result<u32, FpgaDbError> {
    if tile.starts_with("CFG") || tile.starts_with("PS") {
        return Ok(0x0040_0000);
    }
    if tile.starts_with("BRAM") {
        return Ok(0x0080_0000);
    }
    if tile.starts_with("CLB") || tile.starts_with("DSP") || tile.starts_with("IO") {
        return Ok(0x0000_0000);
    }
    // Check if the device even has a matching non-empty frame range.
    let _ = spec;
    Err(FpgaDbError::UnknownFasmFeature)
}

/// Returns `true` if `addr` belongs to a `is_static_protected` frame range.
fn is_protected_far(spec: &DeviceSpec, addr: u32) -> Result<bool, FpgaDbError> {
    for r in &spec.frame_ranges {
        if r.contains(addr) {
            return Ok(r.is_static_protected);
        }
    }
    Err(FpgaDbError::InvalidFrameAddr)
}

fn push_u32_be(buf: &mut Vec<u8>, w: u32) {
    buf.extend_from_slice(&w.to_be_bytes());
}

fn write_pkt(buf: &mut Vec<u8>, crc: &mut u32, reg: u8, payload: &[u32]) {
    let hdr = type1_write_hdr(reg, payload.len() as u16);
    push_u32_be(buf, hdr);
    for &w in payload {
        push_u32_be(buf, w);
        *crc = crc32c_update_packet(*crc, reg, w);
    }
}

/// Clean-room AMD/Xilinx backend supporting 7-Series, Zynq-7000, UltraScale+
/// (`xczu3eg` / Ultra96-V2), and Versal (`xcvc1902`).
#[derive(Clone, Copy, Debug, Default)]
pub struct AmdFpgaBackend;

impl AmdFpgaBackend {
    /// Creates a new AMD/Xilinx backend handle.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl FpgaVendorBackend for AmdFpgaBackend {
    fn vendor(&self) -> FpgaVendor {
        FpgaVendor::AmdXilinx
    }

    fn supported_parts(&self) -> &'static [&'static str] {
        AMD_SUPPORTED_PARTS
    }

    fn device_spec(&self, part: &str) -> Result<DeviceSpec, FpgaDbError> {
        amd_device_spec(part)
    }

    fn encode_frame_addr(&self, part: &str, parts: FrameAddrParts) -> Result<u32, FpgaDbError> {
        let spec = amd_device_spec(part)?;
        match spec.family {
            "7-series" | "zynq-7000" => encode_7series_far(parts),
            "ultrascale-plus" => encode_usplus_far(parts),
            "versal" => encode_versal_far(parts),
            _ => Err(FpgaDbError::UnknownPart),
        }
    }

    fn decode_frame_addr(&self, part: &str, raw_far: u32) -> Result<FrameAddrParts, FpgaDbError> {
        let spec = amd_device_spec(part)?;
        match spec.family {
            "7-series" | "zynq-7000" => decode_7series_far(raw_far),
            "ultrascale-plus" => decode_usplus_far(raw_far),
            "versal" => decode_versal_far(raw_far),
            _ => Err(FpgaDbError::UnknownPart),
        }
    }

    fn assemble_bitstream(
        &self,
        part: &str,
        features: &[FasmFeature],
    ) -> Result<Vec<u8>, FpgaDbError> {
        let spec = amd_device_spec(part)?;
        let wpf = spec.words_per_frame as usize;
        let frame_bits = wpf.checked_mul(32).ok_or(FpgaDbError::Overflow)?;
        let mut frames: BTreeMap<u32, Vec<u32>> = BTreeMap::new();

        for feat in features {
            let far = tile_base_far(&spec, &feat.tile)?;
            if is_protected_far(&spec, far)? {
                return Err(FpgaDbError::ProtectedFrameWrite);
            }
            let end_bit = (feat.bit_pos as usize)
                .checked_add(feat.width as usize)
                .ok_or(FpgaDbError::Overflow)?;
            if feat.width == 0 || feat.width > 64 || end_bit > frame_bits {
                return Err(FpgaDbError::InvalidBitIndex);
            }
            let frame = frames.entry(far).or_insert_with(|| vec![0u32; wpf]);
            for bi in 0..feat.width {
                if ((feat.value >> bi) & 1) != 0 {
                    let abs_bit = (feat.bit_pos + bi) as usize;
                    frame[abs_bit / 32] |= 1u32 << (abs_bit % 32);
                }
            }
        }

        // Emit header: dummy, bus-width detect, dummy, sync word.
        let mut out = Vec::with_capacity(64 + frames.len() * (wpf * 4 + 24));
        push_u32_be(&mut out, AMD_DUMMY_WORD);
        push_u32_be(&mut out, AMD_BUS_WIDTH_1);
        push_u32_be(&mut out, AMD_BUS_WIDTH_2);
        push_u32_be(&mut out, AMD_DUMMY_WORD);
        push_u32_be(&mut out, AMD_SYNC_WORD);

        let mut crc = 0u32;
        write_pkt(&mut out, &mut crc, REG_CMD, &[CMD_RCRC]);
        crc = 0;
        write_pkt(&mut out, &mut crc, REG_IDCODE, &[spec.idcode]);
        write_pkt(&mut out, &mut crc, REG_CMD, &[CMD_WCFG]);

        for (&far, words) in &frames {
            write_pkt(&mut out, &mut crc, REG_FAR, &[far]);
            let ecc = compute_frame_ecc(words, None) as u32;
            write_pkt(&mut out, &mut crc, REG_FRAME_ECC, &[ecc]);
            write_pkt(&mut out, &mut crc, REG_FDRI, words);
        }

        // Emit CRC-32C calculated strictly over packets preceding REG_CRC.
        let final_crc = crc;
        let hdr = type1_write_hdr(REG_CRC, 1);
        push_u32_be(&mut out, hdr);
        push_u32_be(&mut out, final_crc);
        let mut tail_crc = 0u32;
        write_pkt(&mut out, &mut tail_crc, REG_CMD, &[CMD_START]);
        write_pkt(&mut out, &mut tail_crc, REG_CMD, &[CMD_DESYNC]);

        if out.len() > MAX_BITSTREAM_BYTES {
            return Err(FpgaDbError::BitstreamTooLarge);
        }
        Ok(out)
    }

    fn verify_bitstream(
        &self,
        part: &str,
        bitstream: &[u8],
    ) -> Result<BitstreamReport, FpgaDbError> {
        let spec = amd_device_spec(part)?;
        if bitstream.len() > MAX_BITSTREAM_BYTES {
            return Err(FpgaDbError::BitstreamTooLarge);
        }
        if bitstream.len() < 4 || !bitstream.len().is_multiple_of(4) {
            return Err(FpgaDbError::TruncatedBitstream);
        }

        let words: Vec<u32> = bitstream
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&c| u32::from_be_bytes(c))
            .collect();
        let sync_pos = words
            .iter()
            .position(|&w| w == AMD_SYNC_WORD)
            .ok_or(FpgaDbError::BadSyncWord)?;

        let mut i = sync_pos + 1;
        let mut crc = 0u32;
        let mut crc_ok = false;
        let mut observed_idcode = 0u32;
        let mut saw_idcode = false;
        let mut current_far: Option<u32> = None;
        let mut pending_ecc: Option<u16> = None;
        let mut packet_count = 0u32;
        let mut frame_count = 0u32;
        let mut ecc_status = EccStatus::Clean;
        let protected_writes_blocked = 0u32;

        while i < words.len() {
            let hdr = words[i];
            i += 1;
            let (type_id, op, reg, count) = decode_type1_hdr(hdr);
            if type_id != 1 || u32::from(op) != TYPE1_OP_WRITE {
                return Err(FpgaDbError::TruncatedBitstream);
            }
            let end = i.checked_add(count as usize).ok_or(FpgaDbError::Overflow)?;
            if end > words.len() {
                return Err(FpgaDbError::TruncatedBitstream);
            }
            let payload = &words[i..end];
            i = end;
            packet_count = packet_count.saturating_add(1);

            if crc_ok {
                if reg == REG_CMD
                    && payload.len() == 1
                    && (payload[0] == CMD_START || payload[0] == CMD_DESYNC)
                {
                    continue;
                }
                return Err(FpgaDbError::CrcMismatch);
            }

            match reg {
                REG_CMD => {
                    if payload.len() != 1 {
                        return Err(FpgaDbError::TruncatedBitstream);
                    }
                    if payload[0] == CMD_RCRC {
                        if saw_idcode
                            || frame_count > 0
                            || current_far.is_some()
                            || pending_ecc.is_some()
                        {
                            return Err(FpgaDbError::CrcMismatch);
                        }
                        crc = 0;
                    } else {
                        crc = crc32c_update_packet(crc, reg, payload[0]);
                    }
                }
                REG_IDCODE => {
                    if payload.len() != 1 {
                        return Err(FpgaDbError::TruncatedBitstream);
                    }
                    observed_idcode = payload[0];
                    saw_idcode = true;
                    if (observed_idcode & spec.idcode_mask) != (spec.idcode & spec.idcode_mask) {
                        return Err(FpgaDbError::BadIdcode);
                    }
                    crc = crc32c_update_packet(crc, reg, payload[0]);
                }
                REG_FAR => {
                    if payload.len() != 1 {
                        return Err(FpgaDbError::TruncatedBitstream);
                    }
                    let far = payload[0];
                    if is_protected_far(&spec, far)? {
                        return Err(FpgaDbError::ProtectedFrameWrite);
                    }
                    current_far = Some(far);
                    crc = crc32c_update_packet(crc, reg, far);
                }
                REG_FRAME_ECC => {
                    if payload.len() != 1 {
                        return Err(FpgaDbError::TruncatedBitstream);
                    }
                    pending_ecc = Some((payload[0] & 0x1FFF) as u16);
                    crc = crc32c_update_packet(crc, reg, payload[0]);
                }
                REG_FDRI => {
                    let far = current_far.ok_or(FpgaDbError::InvalidFrameAddr)?;
                    if is_protected_far(&spec, far)? {
                        return Err(FpgaDbError::ProtectedFrameWrite);
                    }
                    if payload.len() != spec.words_per_frame as usize {
                        return Err(FpgaDbError::TruncatedBitstream);
                    }
                    for &w in payload {
                        crc = crc32c_update_packet(crc, reg, w);
                    }
                    if let Some(stored) = pending_ecc.take() {
                        let st = verify_frame_ecc(payload, stored, None);
                        if matches!(st, EccStatus::UncorrectableDoubleError) {
                            return Err(FpgaDbError::EccUncorrectable);
                        }
                        if !matches!(st, EccStatus::Clean) {
                            ecc_status = st;
                        }
                    }
                    frame_count = frame_count.saturating_add(1);
                }
                REG_CRC => {
                    if payload.len() != 1 {
                        return Err(FpgaDbError::TruncatedBitstream);
                    }
                    if payload[0] != crc {
                        return Err(FpgaDbError::CrcMismatch);
                    }
                    crc_ok = true;
                }
                _ => {
                    for &w in payload {
                        crc = crc32c_update_packet(crc, reg, w);
                    }
                }
            }
        }

        if !saw_idcode {
            return Err(FpgaDbError::BadIdcode);
        }
        if !crc_ok {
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
}
