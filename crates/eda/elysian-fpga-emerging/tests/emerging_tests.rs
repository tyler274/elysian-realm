//! Host and Miri tests for `elysian-fpga-emerging` covering all 5 vendors,
//! all 10 parts, FAR round-trips, protected frames, and all 3 `#5418` CRC attacks.

use elysian_fpga_db::{
    backend::{FpgaVendorBackend, FrameAddrParts},
    crc_ecc::crc32c_update_packet,
    fasm::FasmFeature,
    schema::{FpgaDbError, FpgaVendor},
};
use elysian_fpga_emerging::*;

fn pkt(reg: u8, payload: &[u32]) -> Vec<u8> {
    let mut out = Vec::new();
    let hdr = 0x2000_0000u32 | (((reg & 0x1F) as u32) << 13) | (payload.len() as u32);
    out.extend_from_slice(&hdr.to_be_bytes());
    for &w in payload {
        out.extend_from_slice(&w.to_be_bytes());
    }
    out
}

#[test]
fn all_ten_parts_assemble_and_verify() {
    let backend = EmergingBackend::new(FpgaVendor::Gowin);
    let feat = FasmFeature {
        tile: "SLICE_X1Y1".to_string(),
        feature: "LUT0.INIT".to_string(),
        bit_pos: 5,
        width: 1,
        value: 1,
    };
    for &part in SUPPORTED_EMERGING_PARTS {
        let spec = backend.device_spec(part).unwrap();
        let raw = backend
            .assemble_bitstream(part, core::slice::from_ref(&feat))
            .unwrap();
        let rep = backend.verify_bitstream(part, &raw).unwrap();
        assert_eq!(rep.observed_idcode, spec.idcode);
        assert!(rep.crc_ok);
        assert_eq!(rep.frame_count, 1);
    }
}

#[test]
fn far_roundtrip_and_reserved_rejection() {
    let backend = EmergingBackend::new(FpgaVendor::Efinix);
    let p = FrameAddrParts {
        block_type: 2,
        top_bottom: true,
        row: 19,
        col: 1023,
        minor: 77,
    };
    let raw = backend.encode_frame_addr("trion-t20", p).unwrap();
    assert_eq!(backend.decode_frame_addr("trion-t20", raw).unwrap(), p);
    assert_eq!(
        backend.decode_frame_addr("trion-t20", raw | FAR_RESERVED_BIT),
        Err(FpgaDbError::InvalidFrameAddr)
    );
}

#[test]
fn reject_mid_stream_cmd_rcrc_wipe() {
    let backend = EmergingBackend::new(FpgaVendor::Gowin);
    let spec = backend.device_spec("gw1n-9").unwrap();
    let wpf = spec.words_per_frame as usize;
    let frame = vec![0u32; wpf];

    let mut bs = Vec::new();
    bs.extend_from_slice(&EMERGING_SYNC_WORD.to_be_bytes());
    bs.extend_from_slice(&pkt(REG_CMD, &[CMD_RCRC]));
    bs.extend_from_slice(&pkt(REG_IDCODE, &[spec.idcode]));
    bs.extend_from_slice(&pkt(REG_FAR, &[0x0000_0400]));
    bs.extend_from_slice(&pkt(REG_FDRI, &frame));
    // Attempt mid-stream CRC reset before REG_CRC.
    bs.extend_from_slice(&pkt(REG_CMD, &[CMD_RCRC]));
    bs.extend_from_slice(&pkt(REG_CRC, &[crc32c_update_packet(0, REG_CMD, CMD_RCRC)]));
    assert_eq!(
        backend.verify_bitstream("gw1n-9", &bs),
        Err(FpgaDbError::CrcMismatch)
    );
}

#[test]
fn reject_post_crc_trailing_injection_and_duplicate_crc() {
    let backend = EmergingBackend::new(FpgaVendor::OpenSilicon);
    let mut bs = backend.assemble_bitstream("gatemate-a1", &[]).unwrap();
    // Append a duplicate REG_CRC packet after valid REG_CRC/START/DESYNC.
    bs.extend_from_slice(&pkt(REG_CRC, &[0]));
    assert_eq!(
        backend.verify_bitstream("gatemate-a1", &bs),
        Err(FpgaDbError::CrcMismatch)
    );

    let mut bs2 = backend.assemble_bitstream("pg2l50h", &[]).unwrap();
    bs2.extend_from_slice(&pkt(REG_FAR, &[0x0000_0400]));
    assert_eq!(
        backend.verify_bitstream("pg2l50h", &bs2),
        Err(FpgaDbError::CrcMismatch)
    );
}

#[test]
fn reject_malformed_lengths_and_protected_frames() {
    let backend = EmergingBackend::new(FpgaVendor::OpenSilicon);
    let spec = backend.device_spec("eg4s20").unwrap();
    let mut bad_len = Vec::new();
    bad_len.extend_from_slice(&EMERGING_SYNC_WORD.to_be_bytes());
    bad_len.extend_from_slice(&pkt(REG_IDCODE, &[spec.idcode, 0]));
    assert_eq!(
        backend.verify_bitstream("eg4s20", &bad_len),
        Err(FpgaDbError::TruncatedBitstream)
    );

    // Attempt write to protected static config frame range (0x2000_0000).
    let mut prot = Vec::new();
    prot.extend_from_slice(&EMERGING_SYNC_WORD.to_be_bytes());
    prot.extend_from_slice(&pkt(REG_CMD, &[CMD_RCRC]));
    prot.extend_from_slice(&pkt(REG_IDCODE, &[spec.idcode]));
    prot.extend_from_slice(&pkt(REG_FAR, &[0x2000_0000]));
    assert_eq!(
        backend.verify_bitstream("eg4s20", &prot),
        Err(FpgaDbError::ProtectedFrameWrite)
    );
}
