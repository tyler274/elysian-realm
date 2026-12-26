//! Clean-room packet-stream assembler and fail-closed bitstream verifier for
//! Lattice and Intel/Altera FPGA backends (`DAB-1446`, `#5418`).
//!
//! Security invariants enforced fail-closed:
//! 1. `PKT_RESET_CRC` is rejected once `IDCODE`, frame data, or CRC has been seen.
//! 2. Once `PKT_CRC` verifies, ONLY `PKT_NOP` or `PKT_END` are permitted; no
//!    trailing `PKT_FAR`, `PKT_FRAME_DATA`, `PKT_FRAME_ECC`, `PKT_IDCODE`, or
//!    duplicate `PKT_CRC` may be injected.
//! 3. Once `PKT_END` is reached, zero trailing words are allowed.
//! 4. Every packet tag enforces an exact `payload_words` count; malformed
//!    lengths return `Err(FpgaDbError::TruncatedBitstream)` immediately.
//! 5. Reserved header bits `[23:16]` must be `0`.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use elysian_fpga_db::backend::{BitstreamReport, FpgaVendorBackend, FrameAddrParts};
use elysian_fpga_db::crc_ecc::{
    EccStatus, compute_frame_ecc, crc32c_update_packet, verify_frame_ecc,
};
use elysian_fpga_db::fasm::FasmFeature;
use elysian_fpga_db::schema::{DeviceSpec, FpgaDbError, FpgaVendor, MAX_BITSTREAM_BYTES};

use crate::devices::{
    BRAM_BASE_FRAME_ADDR, CONFIG_BASE_FRAME_ADDR, INTEL_SUPPORTED_PARTS, LATTICE_SUPPORTED_PARTS,
    LOGIC_BASE_FRAME_ADDR, intel_device_spec, lattice_device_spec,
};
use crate::frame_addr::{
    decode_intel_far, decode_lattice_far, encode_intel_far, encode_lattice_far,
};

/// Public Lattice SysConfig preamble sync signature.
pub const LATTICE_SYNC_WORD: u32 = 0xBDB3_FF00;
/// Clean-room Intel/Altera RBF/SOF packet sync word for this model.
pub const INTEL_SYNC_WORD: u32 = 0x6A6A_6A6A;

/// Reserved packet header bits (`[23:16]` must be zero).
pub const PKT_HDR_RESERVED_MASK: u32 = 0x00FF_0000;

/// Packet tag: no-operation filler.
pub const PKT_NOP: u8 = 0x00;
/// Packet tag: reset CRC accumulator (pre-header ONLY).
pub const PKT_RESET_CRC: u8 = 0x01;
/// Packet tag: device `IDCODE` word.
pub const PKT_IDCODE: u8 = 0x02;
/// Packet tag: configuration frame address word.
pub const PKT_FRAME_ADDR: u8 = 0x03;
/// Packet tag: configuration frame payload (`words_per_frame` words).
pub const PKT_FRAME_DATA: u8 = 0x04;
/// Packet tag: 13-bit SEC-DED frame ECC metadata word.
pub const PKT_FRAME_ECC: u8 = 0x05;
/// Packet tag: packet-stream CRC-32C checksum word.
pub const PKT_CRC: u8 = 0x06;
/// Packet tag: end-of-stream desynchronization marker.
pub const PKT_END: u8 = 0x07;

/// Scalar verifier decision code: packet accepted.
pub const PKT_DECISION_OK: u8 = 0;
/// Scalar verifier decision code: malformed packet length or framing.
pub const PKT_DECISION_ERR_TRUNCATED: u8 = 1;
/// Scalar verifier decision code: mid-stream CRC wipe or post-CRC injection.
pub const PKT_DECISION_ERR_CRC: u8 = 2;
/// Scalar verifier decision code: invalid tag, duplicate packet, or trailing data.
pub const PKT_DECISION_ERR_FRAME: u8 = 3;

/// Encodes a packet header word: `tag[31:24] | 0[23:16] | payload_words[15:0]`.
#[inline]
#[must_use]
pub const fn encode_pkt_hdr(tag: u8, payload_words: u16) -> u32 {
    ((tag as u32) << 24) | (payload_words as u32)
}

/// Decodes a packet header word, rejecting non-zero reserved bits.
#[inline]
pub const fn decode_pkt_hdr(hdr: u32) -> Result<(u8, u16), FpgaDbError> {
    if (hdr & PKT_HDR_RESERVED_MASK) != 0 {
        return Err(FpgaDbError::InvalidFrameAddr);
    }
    Ok((((hdr >> 24) & 0xFF) as u8, (hdr & 0xFFFF) as u16))
}

/// Pure scalar packet-acceptance state machine matching the Verus and Kani models.
///
/// Enforces exact per-tag payload lengths, blocks mid-stream `PKT_RESET_CRC`,
/// blocks post-CRC trailing injections, and blocks anything after `PKT_END`.
#[must_use]
pub const fn check_packet_transition_raw(
    saw_idcode: bool,
    frame_count: u32,
    crc_ok: bool,
    saw_end: bool,
    tag: u8,
    payload_words: u16,
    expected_frame_words: u16,
) -> u8 {
    if saw_end {
        return PKT_DECISION_ERR_FRAME;
    }
    let expected_len = match tag {
        PKT_NOP | PKT_RESET_CRC | PKT_END => 0,
        PKT_IDCODE | PKT_FRAME_ADDR | PKT_FRAME_ECC | PKT_CRC => 1,
        PKT_FRAME_DATA => expected_frame_words,
        _ => return PKT_DECISION_ERR_FRAME,
    };
    if payload_words != expected_len {
        return PKT_DECISION_ERR_TRUNCATED;
    }
    if crc_ok && tag != PKT_NOP && tag != PKT_END {
        return PKT_DECISION_ERR_CRC;
    }
    match tag {
        PKT_RESET_CRC => {
            if saw_idcode || frame_count > 0 || crc_ok {
                PKT_DECISION_ERR_CRC
            } else {
                PKT_DECISION_OK
            }
        }
        PKT_IDCODE => {
            if saw_idcode {
                PKT_DECISION_ERR_FRAME
            } else {
                PKT_DECISION_OK
            }
        }
        PKT_NOP | PKT_FRAME_ADDR | PKT_FRAME_DATA | PKT_FRAME_ECC | PKT_CRC | PKT_END => {
            PKT_DECISION_OK
        }
        _ => PKT_DECISION_ERR_FRAME,
    }
}

fn push_u32_be(buf: &mut Vec<u8>, w: u32) {
    buf.extend_from_slice(&w.to_be_bytes());
}

fn tile_base_far(tile: &str) -> Result<u32, FpgaDbError> {
    if tile.starts_with("CFG") || tile.starts_with("SEC") {
        return Ok(CONFIG_BASE_FRAME_ADDR);
    }
    if tile.starts_with("BRAM") || tile.starts_with("EBR") || tile.starts_with("M20K") {
        return Ok(BRAM_BASE_FRAME_ADDR);
    }
    if tile.starts_with("CLB")
        || tile.starts_with("DSP")
        || tile.starts_with("IO")
        || tile.starts_with("PLC")
        || tile.starts_with("LAB")
        || tile.starts_with("ALM")
    {
        return Ok(LOGIC_BASE_FRAME_ADDR);
    }
    Err(FpgaDbError::UnknownFasmFeature)
}

fn is_protected_far(spec: &DeviceSpec, addr: u32) -> Result<bool, FpgaDbError> {
    for r in &spec.frame_ranges {
        if r.contains(addr) {
            return Ok(r.is_static_protected);
        }
    }
    Err(FpgaDbError::InvalidFrameAddr)
}

fn assemble_packet_stream(
    sync_word: u32,
    spec: &DeviceSpec,
    features: &[FasmFeature],
) -> Result<Vec<u8>, FpgaDbError> {
    if features.len() > elysian_fpga_db::schema::MAX_FASM_FEATURES {
        return Err(FpgaDbError::BitstreamTooLarge);
    }
    let words_per_frame = spec.words_per_frame as usize;
    let frame_bits = words_per_frame
        .checked_mul(32)
        .ok_or(FpgaDbError::Overflow)?;

    let mut frames: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for feat in features {
        let base = tile_base_far(&feat.tile)?;
        if is_protected_far(spec, base)? {
            return Err(FpgaDbError::ProtectedFrameWrite);
        }
        let bit_end = (feat.bit_pos as usize)
            .checked_add(feat.width as usize)
            .ok_or(FpgaDbError::Overflow)?;
        if feat.width == 0 || feat.width > 64 || bit_end > frame_bits {
            return Err(FpgaDbError::InvalidBitIndex);
        }
        let entry = frames
            .entry(base)
            .or_insert_with(|| vec![0u32; words_per_frame]);
        for i in 0..(feat.width as usize) {
            if ((feat.value >> i) & 1) != 0 {
                let b = (feat.bit_pos as usize) + i;
                entry[b / 32] |= 1u32 << (b % 32);
            }
        }
    }

    let mut out = Vec::with_capacity(64 + frames.len() * (words_per_frame * 4 + 24));
    let mut crc = 0u32;
    push_u32_be(&mut out, sync_word);

    // Pre-header CRC reset.
    push_u32_be(&mut out, encode_pkt_hdr(PKT_RESET_CRC, 0));

    // Device IDCODE packet.
    push_u32_be(&mut out, encode_pkt_hdr(PKT_IDCODE, 1));
    push_u32_be(&mut out, spec.idcode);
    crc = crc32c_update_packet(crc, PKT_IDCODE, spec.idcode);

    // Configuration frames with SEC-DED ECC tag.
    for (far, words) in &frames {
        push_u32_be(&mut out, encode_pkt_hdr(PKT_FRAME_ADDR, 1));
        push_u32_be(&mut out, *far);
        crc = crc32c_update_packet(crc, PKT_FRAME_ADDR, *far);

        let ecc = compute_frame_ecc(words, None);
        push_u32_be(&mut out, encode_pkt_hdr(PKT_FRAME_ECC, 1));
        push_u32_be(&mut out, ecc as u32);
        crc = crc32c_update_packet(crc, PKT_FRAME_ECC, ecc as u32);

        push_u32_be(
            &mut out,
            encode_pkt_hdr(PKT_FRAME_DATA, spec.words_per_frame),
        );
        for &w in words {
            push_u32_be(&mut out, w);
            crc = crc32c_update_packet(crc, PKT_FRAME_DATA, w);
        }
    }

    // Final CRC-32C packet and end-of-stream marker.
    push_u32_be(&mut out, encode_pkt_hdr(PKT_CRC, 1));
    push_u32_be(&mut out, crc);
    push_u32_be(&mut out, encode_pkt_hdr(PKT_END, 0));

    if out.len() > MAX_BITSTREAM_BYTES {
        return Err(FpgaDbError::BitstreamTooLarge);
    }
    Ok(out)
}

fn verify_packet_stream(
    sync_word: u32,
    spec: &DeviceSpec,
    bitstream: &[u8],
) -> Result<BitstreamReport, FpgaDbError> {
    if bitstream.len() > MAX_BITSTREAM_BYTES {
        return Err(FpgaDbError::BitstreamTooLarge);
    }
    if bitstream.len() < 4 || !bitstream.len().is_multiple_of(4) {
        return Err(FpgaDbError::TruncatedBitstream);
    }

    let read_u32 = |idx: usize| -> Result<u32, FpgaDbError> {
        let start = idx.checked_mul(4).ok_or(FpgaDbError::Overflow)?;
        let end = start.checked_add(4).ok_or(FpgaDbError::Overflow)?;
        let slice = bitstream
            .get(start..end)
            .ok_or(FpgaDbError::TruncatedBitstream)?;
        Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
    };

    let word_count = bitstream.len() / 4;
    let first_word = read_u32(0)?;
    if first_word != sync_word {
        return Err(FpgaDbError::BadSyncWord);
    }

    let mut pos = 1usize;
    let mut crc = 0u32;
    let mut saw_idcode = false;
    let mut observed_idcode = 0u32;
    let mut current_far: Option<u32> = None;
    let mut pending_ecc: Option<u16> = None;
    let mut packet_count = 0u32;
    let mut frame_count = 0u32;
    let mut crc_ok = false;
    let mut saw_end = false;
    let mut worst_ecc = EccStatus::Clean;

    while pos < word_count {
        let hdr = read_u32(pos)?;
        pos += 1;
        let (tag, payload_words) = decode_pkt_hdr(hdr)?;
        let decision = check_packet_transition_raw(
            saw_idcode,
            frame_count,
            crc_ok,
            saw_end,
            tag,
            payload_words,
            spec.words_per_frame,
        );
        match decision {
            PKT_DECISION_OK => {}
            PKT_DECISION_ERR_TRUNCATED => return Err(FpgaDbError::TruncatedBitstream),
            PKT_DECISION_ERR_CRC => return Err(FpgaDbError::CrcMismatch),
            _ => return Err(FpgaDbError::InvalidFrameAddr),
        }

        let payload_len = payload_words as usize;
        let payload_end = pos.checked_add(payload_len).ok_or(FpgaDbError::Overflow)?;
        if payload_end > word_count {
            return Err(FpgaDbError::TruncatedBitstream);
        }
        packet_count = packet_count.saturating_add(1);

        match tag {
            PKT_NOP => {}
            PKT_RESET_CRC => {
                crc = 0;
            }
            PKT_IDCODE => {
                let id = read_u32(pos)?;
                if (id & spec.idcode_mask) != (spec.idcode & spec.idcode_mask) {
                    return Err(FpgaDbError::BadIdcode);
                }
                observed_idcode = id;
                saw_idcode = true;
                crc = crc32c_update_packet(crc, PKT_IDCODE, id);
            }
            PKT_FRAME_ADDR => {
                let addr = read_u32(pos)?;
                if is_protected_far(spec, addr)? {
                    return Err(FpgaDbError::ProtectedFrameWrite);
                }
                current_far = Some(addr);
                crc = crc32c_update_packet(crc, PKT_FRAME_ADDR, addr);
            }
            PKT_FRAME_ECC => {
                let ecc_word = read_u32(pos)?;
                if ecc_word > 0x1FFF {
                    return Err(FpgaDbError::InvalidBitIndex);
                }
                pending_ecc = Some(ecc_word as u16);
                crc = crc32c_update_packet(crc, PKT_FRAME_ECC, ecc_word);
            }
            PKT_FRAME_DATA => {
                let _far = current_far.ok_or(FpgaDbError::InvalidFrameAddr)?;
                let mut words = Vec::with_capacity(payload_len);
                for i in 0..payload_len {
                    let w = read_u32(pos + i)?;
                    words.push(w);
                    crc = crc32c_update_packet(crc, PKT_FRAME_DATA, w);
                }
                if let Some(expected_ecc) = pending_ecc.take() {
                    let status = verify_frame_ecc(&words, expected_ecc, None);
                    match status {
                        EccStatus::Clean => {}
                        EccStatus::SingleBitError { .. } => {
                            if worst_ecc == EccStatus::Clean {
                                worst_ecc = status;
                            }
                        }
                        EccStatus::UncorrectableDoubleError => {
                            return Err(FpgaDbError::EccUncorrectable);
                        }
                    }
                }
                frame_count = frame_count.saturating_add(1);
            }
            PKT_CRC => {
                let expected_crc = read_u32(pos)?;
                if expected_crc != crc {
                    return Err(FpgaDbError::CrcMismatch);
                }
                crc_ok = true;
            }
            PKT_END => {
                saw_end = true;
            }
            _ => return Err(FpgaDbError::InvalidFrameAddr),
        }

        pos = payload_end;
    }

    if !saw_idcode {
        return Err(FpgaDbError::BadIdcode);
    }
    if !crc_ok {
        return Err(FpgaDbError::CrcMismatch);
    }
    if !saw_end {
        return Err(FpgaDbError::TruncatedBitstream);
    }

    Ok(BitstreamReport {
        observed_idcode,
        packet_count,
        frame_count,
        crc_ok,
        ecc_status: worst_ecc,
        protected_writes_blocked: 0,
    })
}

/// Clean-room Lattice Semiconductor FPGA backend (`iCE40`, `ECP5`, `CrossLink-NX`, `Avant`).
#[derive(Clone, Copy, Debug, Default)]
pub struct LatticeFpgaBackend;

impl LatticeFpgaBackend {
    /// Creates a new stateless Lattice backend instance.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl FpgaVendorBackend for LatticeFpgaBackend {
    fn vendor(&self) -> FpgaVendor {
        FpgaVendor::Lattice
    }

    fn supported_parts(&self) -> &'static [&'static str] {
        LATTICE_SUPPORTED_PARTS
    }

    fn device_spec(&self, part: &str) -> Result<DeviceSpec, FpgaDbError> {
        lattice_device_spec(part)
    }

    fn encode_frame_addr(&self, part: &str, parts: FrameAddrParts) -> Result<u32, FpgaDbError> {
        let _ = lattice_device_spec(part)?;
        encode_lattice_far(parts)
    }

    fn decode_frame_addr(&self, part: &str, raw_far: u32) -> Result<FrameAddrParts, FpgaDbError> {
        let _ = lattice_device_spec(part)?;
        decode_lattice_far(raw_far)
    }

    fn assemble_bitstream(
        &self,
        part: &str,
        features: &[FasmFeature],
    ) -> Result<Vec<u8>, FpgaDbError> {
        let spec = lattice_device_spec(part)?;
        assemble_packet_stream(LATTICE_SYNC_WORD, &spec, features)
    }

    fn verify_bitstream(
        &self,
        part: &str,
        bitstream: &[u8],
    ) -> Result<BitstreamReport, FpgaDbError> {
        let spec = lattice_device_spec(part)?;
        verify_packet_stream(LATTICE_SYNC_WORD, &spec, bitstream)
    }
}

/// Clean-room Intel/Altera FPGA backend (`Cyclone V`, `Cyclone 10`, `Agilex`).
#[derive(Clone, Copy, Debug, Default)]
pub struct IntelFpgaBackend;

impl IntelFpgaBackend {
    /// Creates a new stateless Intel/Altera backend instance.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl FpgaVendorBackend for IntelFpgaBackend {
    fn vendor(&self) -> FpgaVendor {
        FpgaVendor::AlteraIntel
    }

    fn supported_parts(&self) -> &'static [&'static str] {
        INTEL_SUPPORTED_PARTS
    }

    fn device_spec(&self, part: &str) -> Result<DeviceSpec, FpgaDbError> {
        intel_device_spec(part)
    }

    fn encode_frame_addr(&self, part: &str, parts: FrameAddrParts) -> Result<u32, FpgaDbError> {
        let _ = intel_device_spec(part)?;
        encode_intel_far(parts)
    }

    fn decode_frame_addr(&self, part: &str, raw_far: u32) -> Result<FrameAddrParts, FpgaDbError> {
        let _ = intel_device_spec(part)?;
        decode_intel_far(raw_far)
    }

    fn assemble_bitstream(
        &self,
        part: &str,
        features: &[FasmFeature],
    ) -> Result<Vec<u8>, FpgaDbError> {
        let spec = intel_device_spec(part)?;
        assemble_packet_stream(INTEL_SYNC_WORD, &spec, features)
    }

    fn verify_bitstream(
        &self,
        part: &str,
        bitstream: &[u8],
    ) -> Result<BitstreamReport, FpgaDbError> {
        let spec = intel_device_spec(part)?;
        verify_packet_stream(INTEL_SYNC_WORD, &spec, bitstream)
    }
}
