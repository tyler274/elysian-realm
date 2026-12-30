//! Host and Miri integration tests for `elysian-fpga-db` and `elysian-fpga-amd`.

use elysian_fpga_amd::bitstream::{
    AMD_SYNC_WORD, AmdFpgaBackend, CMD_DESYNC, CMD_RCRC, CMD_START, REG_CMD, REG_CRC, REG_FAR,
    REG_FDRI, REG_FRAME_ECC, REG_IDCODE, type1_write_hdr,
};
use elysian_fpga_amd::devices::{IDCODE_XC7A35T, IDCODE_XC7Z020, IDCODE_XCVC1902, IDCODE_XCZU3EG};
use elysian_fpga_db::backend::{AtomicDbCommitLatch, FpgaVendorBackend, FrameAddrParts};
use elysian_fpga_db::crc_ecc::{EccStatus, compute_frame_ecc, crc32c_words, verify_frame_ecc};
use elysian_fpga_db::fasm::{emit_fasm, parse_fasm};
use elysian_fpga_db::schema::FpgaDbError;

#[test]
fn amd_parts_far_roundtrip_and_device_specs() {
    let backend = AmdFpgaBackend::new();
    let expected = [
        ("xc7a35t", IDCODE_XC7A35T, true),
        ("xc7z020", IDCODE_XC7Z020, true),
        ("xczu3eg", IDCODE_XCZU3EG, false),
        ("xcvc1902", IDCODE_XCVC1902, false),
    ];
    for (part, idcode, tb_allowed) in expected {
        let spec = backend.device_spec(part).expect("spec");
        assert_eq!(spec.idcode, idcode);
        let p = FrameAddrParts {
            block_type: 1,
            top_bottom: tb_allowed,
            row: 3,
            col: 12,
            minor: 7,
        };
        let raw = backend.encode_frame_addr(part, p).expect("encode far");
        assert_eq!(backend.decode_frame_addr(part, raw).expect("decode"), p);
        assert_eq!(
            backend.decode_frame_addr(part, raw | 0x8000_0000),
            Err(FpgaDbError::InvalidFrameAddr)
        );
    }
    assert_eq!(
        backend.device_spec("unknown_part"),
        Err(FpgaDbError::UnknownPart)
    );
}

#[test]
fn fasm_roundtrip_assemble_verify_and_tamper_detection() {
    let src = "\
# Comment line
CLBLL_L_X1Y0.SLICEL_X0.ALUT.INIT[15:0] = 0x9696
DSP48E2_X3Y0.USE_MULT[3:0] = 0x5
BRAM36_X4Y0.INIT[7:0] = 0xA5
";
    let feats = parse_fasm(src).expect("parse fasm");
    assert_eq!(feats.len(), 3);
    let emitted = emit_fasm(&feats);
    assert_eq!(parse_fasm(&emitted).expect("reparse"), feats);

    let backend = AmdFpgaBackend::new();
    let bs = backend
        .assemble_bitstream("xczu3eg", &feats)
        .expect("assemble");
    let report = backend.verify_bitstream("xczu3eg", &bs).expect("verify");
    assert_eq!(report.observed_idcode, IDCODE_XCZU3EG);
    assert_eq!(report.frame_count, 2);
    assert!(report.crc_ok);
    assert_eq!(report.ecc_status, EccStatus::Clean);

    // Wrong target part rejected via IDCODE mismatch.
    assert_eq!(
        backend.verify_bitstream("xc7a35t", &bs),
        Err(FpgaDbError::BadIdcode)
    );

    // Bit flip inside payload caught by CRC-32C check.
    let mut bad_crc = bs.clone();
    let mid = bad_crc.len() / 2;
    bad_crc[mid] ^= 0x01;
    assert_eq!(
        backend.verify_bitstream("xczu3eg", &bad_crc),
        Err(FpgaDbError::CrcMismatch)
    );

    // Corrupted sync word rejected.
    let mut bad_sync = bs;
    let sync_bytes = AMD_SYNC_WORD.to_be_bytes();
    let pos = bad_sync
        .windows(4)
        .position(|w| w == sync_bytes)
        .expect("sync");
    bad_sync[pos] ^= 0xFF;
    assert_eq!(
        backend.verify_bitstream("xczu3eg", &bad_sync),
        Err(FpgaDbError::BadSyncWord)
    );

    // Protected static/PS/config frame writes blocked during FASM assembly.
    let bad_fasm = parse_fasm("CFG_X0Y0.LOCK = 1\n").expect("parse");
    assert_eq!(
        backend.assemble_bitstream("xczu3eg", &bad_fasm),
        Err(FpgaDbError::ProtectedFrameWrite)
    );

    // Traversal/control chars blocked by FASM parser.
    assert_eq!(
        parse_fasm("CLB..X0.BAD = 1\n"),
        Err(FpgaDbError::InvalidFasmSyntax)
    );
    assert_eq!(
        parse_fasm("CLB_X0.BAD\x00 = 1\n"),
        Err(FpgaDbError::InvalidFasmSyntax)
    );
}

fn push_pkt(buf: &mut Vec<u8>, reg: u8, payload: &[u32]) {
    buf.extend_from_slice(&type1_write_hdr(reg, payload.len() as u16).to_be_bytes());
    for &w in payload {
        buf.extend_from_slice(&w.to_be_bytes());
    }
}

#[test]
fn verify_bitstream_rejects_crc_bypass_and_malformed_lengths() {
    let backend = AmdFpgaBackend::new();
    let spec = backend.device_spec("xczu3eg").expect("spec");
    let far = backend
        .encode_frame_addr(
            "xczu3eg",
            FrameAddrParts {
                block_type: 0,
                top_bottom: false,
                row: 0,
                col: 1,
                minor: 0,
            },
        )
        .expect("far");
    let frame = vec![0xA5A5_5A5Au32; spec.words_per_frame as usize];

    // 1. Mid-stream CMD_RCRC + REG_CRC(0) wipe attack after IDCODE/FDRI.
    let mut rcrc_wipe = Vec::new();
    rcrc_wipe.extend_from_slice(&AMD_SYNC_WORD.to_be_bytes());
    push_pkt(&mut rcrc_wipe, REG_CMD, &[CMD_RCRC]);
    push_pkt(&mut rcrc_wipe, REG_IDCODE, &[IDCODE_XCZU3EG]);
    push_pkt(&mut rcrc_wipe, REG_FAR, &[far]);
    push_pkt(&mut rcrc_wipe, REG_FDRI, &frame);
    push_pkt(&mut rcrc_wipe, REG_CMD, &[CMD_RCRC]);
    push_pkt(&mut rcrc_wipe, REG_CRC, &[0]);
    push_pkt(&mut rcrc_wipe, REG_CMD, &[CMD_START]);
    push_pkt(&mut rcrc_wipe, REG_CMD, &[CMD_DESYNC]);
    assert_eq!(
        backend.verify_bitstream("xczu3eg", &rcrc_wipe),
        Err(FpgaDbError::CrcMismatch)
    );

    // 2. Post-REG_CRC unverified REG_FAR + REG_FDRI injection and duplicate REG_CRC.
    let feats = parse_fasm("CLBLL_L_X1Y0.SLICEL_X0.ALUT.INIT[15:0] = 0x9696\n").expect("parse");
    let valid = backend.assemble_bitstream("xczu3eg", &feats).expect("asm");
    assert!(backend.verify_bitstream("xczu3eg", &valid).is_ok());

    let mut post_crc_fdri = valid.clone();
    push_pkt(&mut post_crc_fdri, REG_FAR, &[far]);
    push_pkt(&mut post_crc_fdri, REG_FDRI, &frame);
    assert_eq!(
        backend.verify_bitstream("xczu3eg", &post_crc_fdri),
        Err(FpgaDbError::CrcMismatch)
    );

    let mut post_crc_dup = valid;
    push_pkt(&mut post_crc_dup, REG_CRC, &[0]);
    assert_eq!(
        backend.verify_bitstream("xczu3eg", &post_crc_dup),
        Err(FpgaDbError::CrcMismatch)
    );

    // 3. Malformed payload.len() != 1 on single-word registers.
    for reg in [REG_CMD, REG_IDCODE, REG_FAR, REG_FRAME_ECC, REG_CRC] {
        let mut bad_len = Vec::new();
        bad_len.extend_from_slice(&AMD_SYNC_WORD.to_be_bytes());
        push_pkt(&mut bad_len, REG_CMD, &[CMD_RCRC]);
        if reg != REG_IDCODE {
            push_pkt(&mut bad_len, REG_IDCODE, &[IDCODE_XCZU3EG]);
        }
        push_pkt(&mut bad_len, reg, &[1, 2]);
        assert_eq!(
            backend.verify_bitstream("xczu3eg", &bad_len),
            Err(FpgaDbError::TruncatedBitstream),
            "expected TruncatedBitstream for reg={reg}"
        );
    }
}

#[test]
fn crc32c_and_secded_ecc_primitives() {
    let mut frame = [0x1234_5678u32, 0x9ABC_DEF0, 0x0000_FFFF, 0xAAAA_5555];
    assert_ne!(crc32c_words(&frame), 0);
    let ecc = compute_frame_ecc(&frame, None);
    assert_eq!(verify_frame_ecc(&frame, ecc, None), EccStatus::Clean);

    // Single-bit flip located accurately.
    frame[1] ^= 1 << 9;
    assert_eq!(
        verify_frame_ecc(&frame, ecc, None),
        EccStatus::SingleBitError {
            word_idx: 1,
            bit_idx: 9,
        }
    );

    // Double-bit flip detected as uncorrectable.
    frame[2] ^= 1 << 3;
    assert_eq!(
        verify_frame_ecc(&frame, ecc, None),
        EccStatus::UncorrectableDoubleError
    );

    let latch = AtomicDbCommitLatch::new();
    latch.record_commit();
    latch.latch_fault();
    latch.record_commit();
    assert_eq!(latch.snapshot(), (true, 2));
}
