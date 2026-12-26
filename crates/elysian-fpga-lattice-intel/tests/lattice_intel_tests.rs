//! Integration and `#5418` security-regression tests for
//! `elysian-fpga-lattice-intel`.

use elysian_fpga_db::backend::{FpgaVendorBackend, FrameAddrParts};
use elysian_fpga_db::crc_ecc::{EccStatus, compute_frame_ecc, crc32c_update_packet};
use elysian_fpga_db::fasm::FasmFeature;
use elysian_fpga_db::schema::{FpgaDbError, FpgaVendor};

use elysian_fpga_lattice_intel::bitstream::{
    INTEL_SYNC_WORD, IntelFpgaBackend, LATTICE_SYNC_WORD, LatticeFpgaBackend, PKT_CRC, PKT_END,
    PKT_FRAME_ADDR, PKT_FRAME_DATA, PKT_FRAME_ECC, PKT_IDCODE, PKT_NOP, PKT_RESET_CRC,
    encode_pkt_hdr,
};
use elysian_fpga_lattice_intel::devices::{
    BRAM_BASE_FRAME_ADDR, CONFIG_BASE_FRAME_ADDR, INTEL_SUPPORTED_PARTS, LATTICE_SUPPORTED_PARTS,
    LOGIC_BASE_FRAME_ADDR,
};
use elysian_fpga_lattice_intel::frame_addr::{
    INTEL_FAR_RESERVED_MASK, LATTICE_FAR_RESERVED_MASK, decode_intel_far, decode_lattice_far,
    encode_intel_far, encode_lattice_far,
};
use elysian_fpga_lattice_intel::latch::AtomicBackendVerifyLatch;

fn push_word(buf: &mut Vec<u8>, w: u32) {
    buf.extend_from_slice(&w.to_be_bytes());
}

fn read_word(buf: &[u8], idx: usize) -> u32 {
    let start = idx * 4;
    u32::from_be_bytes([buf[start], buf[start + 1], buf[start + 2], buf[start + 3]])
}

fn sample_features() -> Vec<FasmFeature> {
    vec![
        FasmFeature {
            tile: "CLB_X1Y0".into(),
            feature: "LUT.INIT".into(),
            bit_pos: 0,
            width: 4,
            value: 0b1011,
        },
        FasmFeature {
            tile: "BRAM_X3Y0".into(),
            feature: "EN".into(),
            bit_pos: 12,
            width: 2,
            value: 0b11,
        },
    ]
}

#[allow(clippy::too_many_arguments)]
fn build_raw_stream(
    sync_word: u32,
    idcode: u32,
    words_per_frame: u16,
    frame_addr: u32,
    frame_words: &[u32],
    ecc_override: Option<u16>,
    post_crc_tail: &[(u8, Vec<u32>)],
    append_end: bool,
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut crc = 0u32;
    push_word(&mut out, sync_word);
    push_word(&mut out, encode_pkt_hdr(PKT_RESET_CRC, 0));

    push_word(&mut out, encode_pkt_hdr(PKT_IDCODE, 1));
    push_word(&mut out, idcode);
    crc = crc32c_update_packet(crc, PKT_IDCODE, idcode);

    push_word(&mut out, encode_pkt_hdr(PKT_FRAME_ADDR, 1));
    push_word(&mut out, frame_addr);
    crc = crc32c_update_packet(crc, PKT_FRAME_ADDR, frame_addr);

    let ecc = ecc_override.unwrap_or_else(|| compute_frame_ecc(frame_words, None));
    push_word(&mut out, encode_pkt_hdr(PKT_FRAME_ECC, 1));
    push_word(&mut out, ecc as u32);
    crc = crc32c_update_packet(crc, PKT_FRAME_ECC, ecc as u32);

    push_word(&mut out, encode_pkt_hdr(PKT_FRAME_DATA, words_per_frame));
    for &w in frame_words {
        push_word(&mut out, w);
        crc = crc32c_update_packet(crc, PKT_FRAME_DATA, w);
    }

    push_word(&mut out, encode_pkt_hdr(PKT_CRC, 1));
    push_word(&mut out, crc);

    for (tag, payload) in post_crc_tail {
        push_word(&mut out, encode_pkt_hdr(*tag, payload.len() as u16));
        for &w in payload {
            push_word(&mut out, w);
        }
    }

    if append_end {
        push_word(&mut out, encode_pkt_hdr(PKT_END, 0));
    }
    out
}

#[test]
fn roundtrip_all_lattice_parts() {
    let backend = LatticeFpgaBackend::new();
    assert_eq!(backend.vendor(), FpgaVendor::Lattice);
    assert_eq!(backend.supported_parts(), LATTICE_SUPPORTED_PARTS);
    let features = sample_features();

    for &part in LATTICE_SUPPORTED_PARTS {
        let spec = backend.device_spec(part).expect("valid Lattice spec");
        assert_eq!(spec.vendor, FpgaVendor::Lattice);
        let bs = backend
            .assemble_bitstream(part, &features)
            .expect("assemble Lattice bitstream");
        let report = backend
            .verify_bitstream(part, &bs)
            .expect("verify Lattice bitstream");
        assert!(report.crc_ok);
        assert_eq!(report.observed_idcode, spec.idcode);
        assert_eq!(report.frame_count, 2);
        assert_eq!(report.ecc_status, EccStatus::Clean);
    }
}

#[test]
fn roundtrip_all_intel_parts() {
    let backend = IntelFpgaBackend::new();
    assert_eq!(backend.vendor(), FpgaVendor::AlteraIntel);
    assert_eq!(backend.supported_parts(), INTEL_SUPPORTED_PARTS);
    let features = sample_features();

    for &part in INTEL_SUPPORTED_PARTS {
        let spec = backend.device_spec(part).expect("valid Intel spec");
        assert_eq!(spec.vendor, FpgaVendor::AlteraIntel);
        let bs = backend
            .assemble_bitstream(part, &features)
            .expect("assemble Intel bitstream");
        let report = backend
            .verify_bitstream(part, &bs)
            .expect("verify Intel bitstream");
        assert!(report.crc_ok);
        assert_eq!(report.observed_idcode, spec.idcode);
        assert_eq!(report.frame_count, 2);
        assert_eq!(report.ecc_status, EccStatus::Clean);
    }
}

#[test]
fn unknown_part_and_far_reserved_bits_rejected() {
    let lat = LatticeFpgaBackend::new();
    let intel = IntelFpgaBackend::new();
    assert_eq!(lat.device_spec("unknown"), Err(FpgaDbError::UnknownPart));
    assert_eq!(intel.device_spec("unknown"), Err(FpgaDbError::UnknownPart));

    let good = FrameAddrParts {
        block_type: 2,
        top_bottom: true,
        row: 0x15,
        col: 0x42,
        minor: 0x1B,
    };
    let lat_raw = encode_lattice_far(good).unwrap();
    assert_eq!(decode_lattice_far(lat_raw), Ok(good));
    assert_eq!(
        decode_lattice_far(lat_raw | LATTICE_FAR_RESERVED_MASK),
        Err(FpgaDbError::InvalidFrameAddr)
    );
    assert_eq!(
        decode_lattice_far(3u32 << 22),
        Err(FpgaDbError::InvalidFrameAddr)
    );

    let intel_raw = encode_intel_far(good).unwrap();
    assert_eq!(decode_intel_far(intel_raw), Ok(good));
    assert_eq!(
        decode_intel_far(intel_raw | INTEL_FAR_RESERVED_MASK),
        Err(FpgaDbError::InvalidFrameAddr)
    );
    assert_eq!(
        decode_intel_far(3u32 << 22),
        Err(FpgaDbError::InvalidFrameAddr)
    );
    assert_eq!(
        encode_intel_far(FrameAddrParts {
            minor: 0x40,
            ..good
        }),
        Err(FpgaDbError::InvalidFrameAddr)
    );
}

#[test]
fn rejects_mid_stream_reset_crc_bypass() {
    let backend = LatticeFpgaBackend::new();
    let spec = backend.device_spec("ecp5_85f").unwrap();
    let mut out = Vec::new();
    push_word(&mut out, LATTICE_SYNC_WORD);
    push_word(&mut out, encode_pkt_hdr(PKT_IDCODE, 1));
    push_word(&mut out, spec.idcode);
    // Attack: mid-stream PKT_RESET_CRC after IDCODE to wipe CRC accumulator.
    push_word(&mut out, encode_pkt_hdr(PKT_RESET_CRC, 0));
    push_word(&mut out, encode_pkt_hdr(PKT_CRC, 1));
    push_word(&mut out, 0);
    push_word(&mut out, encode_pkt_hdr(PKT_END, 0));
    assert_eq!(
        backend.verify_bitstream("ecp5_85f", &out),
        Err(FpgaDbError::CrcMismatch)
    );

    // Also reject PKT_RESET_CRC after frame data.
    let frame = vec![0xA5A5_5A5Au32; spec.words_per_frame as usize];
    let mut out2 = Vec::new();
    push_word(&mut out2, LATTICE_SYNC_WORD);
    push_word(&mut out2, encode_pkt_hdr(PKT_IDCODE, 1));
    push_word(&mut out2, spec.idcode);
    push_word(&mut out2, encode_pkt_hdr(PKT_FRAME_ADDR, 1));
    push_word(&mut out2, LOGIC_BASE_FRAME_ADDR);
    push_word(
        &mut out2,
        encode_pkt_hdr(PKT_FRAME_DATA, spec.words_per_frame),
    );
    for w in &frame {
        push_word(&mut out2, *w);
    }
    push_word(&mut out2, encode_pkt_hdr(PKT_RESET_CRC, 0));
    push_word(&mut out2, encode_pkt_hdr(PKT_CRC, 1));
    push_word(&mut out2, 0);
    push_word(&mut out2, encode_pkt_hdr(PKT_END, 0));
    assert_eq!(
        backend.verify_bitstream("ecp5_85f", &out2),
        Err(FpgaDbError::CrcMismatch)
    );
}

#[test]
fn rejects_post_crc_injections_and_duplicate_crc() {
    let backend = IntelFpgaBackend::new();
    let spec = backend.device_spec("5ceba4").unwrap();
    let frame = vec![0x1122_3344u32; spec.words_per_frame as usize];

    // Valid stream with PKT_NOP between PKT_CRC and PKT_END must succeed.
    let ok_nop = build_raw_stream(
        INTEL_SYNC_WORD,
        spec.idcode,
        spec.words_per_frame,
        BRAM_BASE_FRAME_ADDR,
        &frame,
        None,
        &[(PKT_NOP, vec![])],
        true,
    );
    assert!(backend.verify_bitstream("5ceba4", &ok_nop).is_ok());

    // Post-CRC PKT_FRAME_ADDR injection must fail.
    let inj_far = build_raw_stream(
        INTEL_SYNC_WORD,
        spec.idcode,
        spec.words_per_frame,
        BRAM_BASE_FRAME_ADDR,
        &frame,
        None,
        &[(PKT_FRAME_ADDR, vec![LOGIC_BASE_FRAME_ADDR])],
        true,
    );
    assert_eq!(
        backend.verify_bitstream("5ceba4", &inj_far),
        Err(FpgaDbError::CrcMismatch)
    );

    // Post-CRC PKT_FRAME_DATA injection must fail.
    let inj_data = build_raw_stream(
        INTEL_SYNC_WORD,
        spec.idcode,
        spec.words_per_frame,
        BRAM_BASE_FRAME_ADDR,
        &frame,
        None,
        &[(PKT_FRAME_DATA, frame.clone())],
        true,
    );
    assert_eq!(
        backend.verify_bitstream("5ceba4", &inj_data),
        Err(FpgaDbError::CrcMismatch)
    );

    // Post-CRC duplicate PKT_CRC must fail.
    let dup_crc = build_raw_stream(
        INTEL_SYNC_WORD,
        spec.idcode,
        spec.words_per_frame,
        BRAM_BASE_FRAME_ADDR,
        &frame,
        None,
        &[(PKT_CRC, vec![0])],
        true,
    );
    assert_eq!(
        backend.verify_bitstream("5ceba4", &dup_crc),
        Err(FpgaDbError::CrcMismatch)
    );
}

#[test]
fn rejects_post_end_trailing_words_and_malformed_lengths() {
    let backend = LatticeFpgaBackend::new();
    let spec = backend.device_spec("lifcl_40").unwrap();
    let frame = vec![0u32; spec.words_per_frame as usize];

    // Trailing PKT_NOP after PKT_END must be rejected.
    let mut trailing = build_raw_stream(
        LATTICE_SYNC_WORD,
        spec.idcode,
        spec.words_per_frame,
        LOGIC_BASE_FRAME_ADDR,
        &frame,
        None,
        &[],
        true,
    );
    push_word(&mut trailing, encode_pkt_hdr(PKT_NOP, 0));
    assert_eq!(
        backend.verify_bitstream("lifcl_40", &trailing),
        Err(FpgaDbError::InvalidFrameAddr)
    );

    // Malformed payload lengths for single-word and zero-word tags.
    for &(tag, bad_len) in &[
        (PKT_NOP, 1u16),
        (PKT_RESET_CRC, 1),
        (PKT_END, 1),
        (PKT_IDCODE, 2),
        (PKT_FRAME_ADDR, 0),
        (PKT_FRAME_ECC, 2),
        (PKT_CRC, 0),
        (PKT_FRAME_DATA, spec.words_per_frame - 1),
    ] {
        let mut bad = Vec::new();
        push_word(&mut bad, LATTICE_SYNC_WORD);
        push_word(&mut bad, encode_pkt_hdr(tag, bad_len));
        for _ in 0..bad_len {
            push_word(&mut bad, 0);
        }
        assert_eq!(
            backend.verify_bitstream("lifcl_40", &bad),
            Err(FpgaDbError::TruncatedBitstream),
            "tag={tag} bad_len={bad_len}"
        );
    }

    // Reserved header bits [23:16] must be rejected.
    let mut res = Vec::new();
    push_word(&mut res, LATTICE_SYNC_WORD);
    push_word(&mut res, encode_pkt_hdr(PKT_NOP, 0) | 0x0001_0000);
    assert_eq!(
        backend.verify_bitstream("lifcl_40", &res),
        Err(FpgaDbError::InvalidFrameAddr)
    );
}

#[test]
fn rejects_protected_writes_bad_sync_idcode_crc_and_ecc() {
    let lat = LatticeFpgaBackend::new();
    let spec = lat.device_spec("ice40up5k").unwrap();

    // Assemble rejects CFG (protected) feature.
    let prot_feat = [FasmFeature {
        tile: "CFG_X0Y0".into(),
        feature: "LOCK".into(),
        bit_pos: 0,
        width: 1,
        value: 1,
    }];
    assert_eq!(
        lat.assemble_bitstream("ice40up5k", &prot_feat),
        Err(FpgaDbError::ProtectedFrameWrite)
    );

    // Verify rejects protected frame address.
    let frame = vec![0x0102_0304u32; spec.words_per_frame as usize];
    let prot_bs = build_raw_stream(
        LATTICE_SYNC_WORD,
        spec.idcode,
        spec.words_per_frame,
        CONFIG_BASE_FRAME_ADDR,
        &frame,
        None,
        &[],
        true,
    );
    assert_eq!(
        lat.verify_bitstream("ice40up5k", &prot_bs),
        Err(FpgaDbError::ProtectedFrameWrite)
    );

    // Bad sync word.
    let bad_sync = build_raw_stream(
        0xDEAD_BEEF,
        spec.idcode,
        spec.words_per_frame,
        LOGIC_BASE_FRAME_ADDR,
        &frame,
        None,
        &[],
        true,
    );
    assert_eq!(
        lat.verify_bitstream("ice40up5k", &bad_sync),
        Err(FpgaDbError::BadSyncWord)
    );

    // Bad IDCODE.
    let bad_id = build_raw_stream(
        LATTICE_SYNC_WORD,
        spec.idcode ^ 1,
        spec.words_per_frame,
        LOGIC_BASE_FRAME_ADDR,
        &frame,
        None,
        &[],
        true,
    );
    assert_eq!(
        lat.verify_bitstream("ice40up5k", &bad_id),
        Err(FpgaDbError::BadIdcode)
    );

    // Corrupted CRC.
    let mut bad_crc = build_raw_stream(
        LATTICE_SYNC_WORD,
        spec.idcode,
        spec.words_per_frame,
        LOGIC_BASE_FRAME_ADDR,
        &frame,
        None,
        &[],
        true,
    );
    let last_word_idx = bad_crc.len() / 4 - 2; // PKT_CRC value just before PKT_END
    let flipped = read_word(&bad_crc, last_word_idx) ^ 0xFFFF_FFFF;
    bad_crc[last_word_idx * 4..last_word_idx * 4 + 4].copy_from_slice(&flipped.to_be_bytes());
    assert_eq!(
        lat.verify_bitstream("ice40up5k", &bad_crc),
        Err(FpgaDbError::CrcMismatch)
    );

    // Double-bit ECC error (valid CRC over corrupted frame data).
    let mut corrupted = frame.clone();
    let clean_ecc = compute_frame_ecc(&frame, None);
    corrupted[0] ^= 0b11;
    let dbl_ecc = build_raw_stream(
        LATTICE_SYNC_WORD,
        spec.idcode,
        spec.words_per_frame,
        LOGIC_BASE_FRAME_ADDR,
        &corrupted,
        Some(clean_ecc),
        &[],
        true,
    );
    assert_eq!(
        lat.verify_bitstream("ice40up5k", &dbl_ecc),
        Err(FpgaDbError::EccUncorrectable)
    );

    // Single-bit ECC error reported as recoverable warning.
    let mut one_bit = frame.clone();
    one_bit[0] ^= 0b1;
    let sgl_ecc = build_raw_stream(
        LATTICE_SYNC_WORD,
        spec.idcode,
        spec.words_per_frame,
        LOGIC_BASE_FRAME_ADDR,
        &one_bit,
        Some(clean_ecc),
        &[],
        true,
    );
    let rep = lat.verify_bitstream("ice40up5k", &sgl_ecc).unwrap();
    assert!(matches!(rep.ecc_status, EccStatus::SingleBitError { .. }));

    // Unaligned bitstream rejected.
    assert_eq!(
        lat.verify_bitstream("ice40up5k", &[0u8; 5]),
        Err(FpgaDbError::TruncatedBitstream)
    );

    // Missing PKT_END rejected.
    let no_end = build_raw_stream(
        LATTICE_SYNC_WORD,
        spec.idcode,
        spec.words_per_frame,
        LOGIC_BASE_FRAME_ADDR,
        &frame,
        None,
        &[],
        false,
    );
    assert_eq!(
        lat.verify_bitstream("ice40up5k", &no_end),
        Err(FpgaDbError::TruncatedBitstream)
    );
}

#[test]
fn verify_latch_fault_is_absorbing() {
    let latch = AtomicBackendVerifyLatch::new();
    assert_eq!(latch.snapshot(), (false, 0));
    latch.record_verified();
    latch.record_verified();
    assert_eq!(latch.snapshot(), (false, 2));
    latch.latch_fault();
    latch.record_verified();
    assert_eq!(latch.snapshot(), (true, 3));
}
