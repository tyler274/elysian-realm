//! Zero-`kani::assume` Kani harnesses for `elysian-fpga-amd`.

use elysian_fpga_db::backend::FrameAddrParts;

use crate::bitstream::{decode_type1_hdr, type1_write_hdr};
use crate::far::{
    decode_7series_far, decode_usplus_far, decode_versal_far, encode_7series_far,
    encode_usplus_far, encode_versal_far,
};

#[kani::proof]
fn kani_7series_far_roundtrip() {
    let parts = FrameAddrParts {
        block_type: kani::any(),
        top_bottom: kani::any(),
        row: kani::any(),
        col: kani::any(),
        minor: kani::any(),
    };
    if let Ok(raw) = encode_7series_far(parts) {
        assert_eq!(decode_7series_far(raw), Ok(parts));
    }
}

#[kani::proof]
fn kani_usplus_far_roundtrip() {
    let parts = FrameAddrParts {
        block_type: kani::any(),
        top_bottom: kani::any(),
        row: kani::any(),
        col: kani::any(),
        minor: kani::any(),
    };
    if let Ok(raw) = encode_usplus_far(parts) {
        assert!(!parts.top_bottom);
        assert_eq!(decode_usplus_far(raw), Ok(parts));
    }
}

#[kani::proof]
fn kani_versal_far_roundtrip() {
    let parts = FrameAddrParts {
        block_type: kani::any(),
        top_bottom: kani::any(),
        row: kani::any(),
        col: kani::any(),
        minor: kani::any(),
    };
    if let Ok(raw) = encode_versal_far(parts) {
        assert!(!parts.top_bottom);
        assert_eq!(decode_versal_far(raw), Ok(parts));
    }
}

#[kani::proof]
fn kani_type1_hdr_roundtrip() {
    let reg: u8 = kani::any();
    let count: u16 = kani::any();
    if reg <= 0x1F && count <= 0x07FF {
        let hdr = type1_write_hdr(reg, count);
        let (t, op, r, c) = decode_type1_hdr(hdr);
        assert_eq!(t, 1);
        assert_eq!(op, 2);
        assert_eq!(r, reg);
        assert_eq!(c, count);
    }
}
