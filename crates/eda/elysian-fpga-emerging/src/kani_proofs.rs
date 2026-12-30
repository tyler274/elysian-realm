//! Bounded Kani harnesses for `elysian-fpga-emerging` (zero `kani::assume`).

use elysian_fpga_db::backend::FrameAddrParts;

use crate::far::{
    FAR_MAX_BLOCK_TYPE, FAR_MAX_COL, FAR_MAX_ROW, FAR_RESERVED_BIT, decode_emerging_far,
    encode_emerging_far,
};

#[kani::proof]
fn kani_far_roundtrip_canonical() {
    let parts = FrameAddrParts {
        block_type: kani::any(),
        top_bottom: kani::any(),
        row: kani::any(),
        col: kani::any(),
        minor: kani::any(),
    };
    if let Ok(raw) = encode_emerging_far(parts) {
        assert!((raw & FAR_RESERVED_BIT) == 0);
        assert!(parts.block_type <= FAR_MAX_BLOCK_TYPE);
        assert!(parts.row <= FAR_MAX_ROW);
        assert!(parts.col <= FAR_MAX_COL);
        assert_eq!(decode_emerging_far(raw), Ok(parts));
    }
}

#[kani::proof]
fn kani_far_decode_rejects_reserved_bits() {
    let raw: u32 = kani::any();
    if (raw & FAR_RESERVED_BIT) != 0 || (raw & 0x0000_0300) != 0 {
        assert!(decode_emerging_far(raw).is_err());
    }
}

#[kani::proof]
fn kani_far_encode_rejects_oob() {
    let block_type: u8 = kani::any();
    let row: u8 = kani::any();
    let col: u16 = kani::any();
    let parts = FrameAddrParts {
        block_type,
        top_bottom: false,
        row,
        col,
        minor: 0,
    };
    if block_type > FAR_MAX_BLOCK_TYPE || row > FAR_MAX_ROW || col > FAR_MAX_COL {
        assert!(encode_emerging_far(parts).is_err());
    }
}
