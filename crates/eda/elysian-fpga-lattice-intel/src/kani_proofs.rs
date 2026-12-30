//! Zero-`kani::assume` Kani harnesses for `elysian-fpga-lattice-intel`.

use elysian_fpga_db::backend::FrameAddrParts;

use crate::bitstream::{
    PKT_CRC, PKT_DECISION_ERR_CRC, PKT_DECISION_ERR_FRAME, PKT_DECISION_ERR_TRUNCATED,
    PKT_DECISION_OK, PKT_END, PKT_FRAME_ADDR, PKT_FRAME_DATA, PKT_FRAME_ECC, PKT_HDR_RESERVED_MASK,
    PKT_IDCODE, PKT_NOP, PKT_RESET_CRC, check_packet_transition_raw, decode_pkt_hdr,
    encode_pkt_hdr,
};
use crate::frame_addr::{
    decode_intel_far, decode_lattice_far, encode_intel_far, encode_lattice_far,
};
use crate::latch::{pack_verify_latch, unpack_verify_latch};

#[kani::proof]
fn kani_lattice_far_roundtrip() {
    let parts = FrameAddrParts {
        block_type: kani::any(),
        top_bottom: kani::any(),
        row: kani::any(),
        col: kani::any(),
        minor: kani::any(),
    };
    if let Ok(raw) = encode_lattice_far(parts) {
        assert_eq!(decode_lattice_far(raw), Ok(parts));
    }
}

#[kani::proof]
fn kani_intel_far_roundtrip() {
    let parts = FrameAddrParts {
        block_type: kani::any(),
        top_bottom: kani::any(),
        row: kani::any(),
        col: kani::any(),
        minor: kani::any(),
    };
    if let Ok(raw) = encode_intel_far(parts) {
        assert_eq!(decode_intel_far(raw), Ok(parts));
    }
}

#[kani::proof]
fn kani_pkt_hdr_roundtrip_and_reserved_reject() {
    let tag: u8 = kani::any();
    let payload_words: u16 = kani::any();
    let hdr = encode_pkt_hdr(tag, payload_words);
    assert_eq!(decode_pkt_hdr(hdr), Ok((tag, payload_words)));

    let raw: u32 = kani::any();
    if (raw & PKT_HDR_RESERVED_MASK) != 0 {
        assert!(decode_pkt_hdr(raw).is_err());
    }
}

#[kani::proof]
fn kani_packet_transition_blocks_rcrc_and_post_crc() {
    let saw_idcode: bool = kani::any();
    let frame_count: u32 = kani::any();
    let crc_ok: bool = kani::any();
    let saw_end: bool = kani::any();
    let tag: u8 = kani::any();
    let payload_words: u16 = kani::any();
    let expected_frame_words: u16 = kani::any();

    let dec = check_packet_transition_raw(
        saw_idcode,
        frame_count,
        crc_ok,
        saw_end,
        tag,
        payload_words,
        expected_frame_words,
    );

    if saw_end {
        assert_eq!(dec, PKT_DECISION_ERR_FRAME);
    }
    if dec == PKT_DECISION_OK && tag == PKT_RESET_CRC {
        assert!(!saw_idcode && frame_count == 0 && !crc_ok && !saw_end);
    }
    if dec == PKT_DECISION_OK && crc_ok {
        assert!(tag == PKT_NOP || tag == PKT_END);
    }
    if dec == PKT_DECISION_OK && tag == PKT_IDCODE {
        assert!(!saw_idcode);
    }
}

#[kani::proof]
fn kani_packet_transition_enforces_exact_lengths() {
    let saw_idcode: bool = kani::any();
    let frame_count: u32 = kani::any();
    let crc_ok: bool = kani::any();
    let tag: u8 = kani::any();
    let payload_words: u16 = kani::any();
    let expected_frame_words: u16 = kani::any();

    let dec = check_packet_transition_raw(
        saw_idcode,
        frame_count,
        crc_ok,
        false,
        tag,
        payload_words,
        expected_frame_words,
    );

    match tag {
        PKT_NOP | PKT_RESET_CRC | PKT_END if payload_words != 0 => {
            assert_eq!(dec, PKT_DECISION_ERR_TRUNCATED);
        }
        PKT_IDCODE | PKT_FRAME_ADDR | PKT_FRAME_ECC | PKT_CRC if payload_words != 1 => {
            assert_eq!(dec, PKT_DECISION_ERR_TRUNCATED);
        }
        PKT_FRAME_DATA if payload_words != expected_frame_words => {
            assert_eq!(dec, PKT_DECISION_ERR_TRUNCATED);
        }
        t if t > PKT_END => {
            assert_eq!(dec, PKT_DECISION_ERR_FRAME);
        }
        _ => {
            assert!(
                dec == PKT_DECISION_OK
                    || dec == PKT_DECISION_ERR_CRC
                    || dec == PKT_DECISION_ERR_FRAME
            );
        }
    }
}

#[kani::proof]
fn kani_verify_latch_fault_absorbing() {
    let faulted: bool = kani::any();
    let count: u32 = kani::any();
    let packed = pack_verify_latch(faulted, count);
    assert_eq!(unpack_verify_latch(packed), (faulted, count));

    if faulted {
        let next = pack_verify_latch(true, count.saturating_add(1));
        assert!(unpack_verify_latch(next).0);
    }
}
