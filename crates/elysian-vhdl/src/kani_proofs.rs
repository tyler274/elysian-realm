//! Zero-`kani::assume` bounded model-checking proofs for `elysian-vhdl`.

use crate::lexer::parse_bit_string;

#[kani::proof]
fn kani_vhdl_bit_string_width_bounded() {
    let r: u8 = kani::any();
    if let Some(lit) = parse_bit_string(r, "1010") {
        assert!(lit.width >= 4 && lit.width <= 16);
    }
}

#[kani::proof]
fn kani_vhdl_empty_bit_string_rejected() {
    let r: u8 = kani::any();
    assert!(parse_bit_string(r, "").is_none());
}
