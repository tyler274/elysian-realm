//! Zero-`kani::assume` bounded model-checking proofs for `elysian-sv`.

use crate::lexer::parse_sized_literal;
use elysian_eda_ir::limits::MAX_BITVECTOR_WIDTH;

#[kani::proof]
fn kani_sv_literal_rejects_oversized_width() {
    let w: u32 = kani::any();
    if let Some(lit) = parse_sized_literal(w, b'h', "f") {
        assert!(lit.width >= 1 && lit.width <= 128);
        assert!(lit.width <= MAX_BITVECTOR_WIDTH);
    }
}

#[kani::proof]
fn kani_sv_literal_masks_value_to_width() {
    let w: u32 = kani::any();
    if w >= 1
        && w < 64
        && let Some(lit) = parse_sized_literal(w, b'h', "ffffffffffffffff")
    {
        assert!(lit.value < (1u128 << w));
        assert_eq!(lit.unknown_mask, 0);
    }
}
