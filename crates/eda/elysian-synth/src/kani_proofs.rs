//! Zero-`kani::assume` Kani harnesses for `elysian-synth`.

use crate::aig::{AigLit, pack_stats, simplify_and_const, unpack_stats};
use crate::techmap::{
    BRAM18K_MAX_BITS, BramKind, LUTRAM_MAX_BITS, MAX_LUT_K, MIN_LUT_K, classify_bram,
    dsp48_tile_count, is_valid_lut_k,
};

#[kani::proof]
fn kani_aig_lit_pack_roundtrip() {
    let node_id: u32 = kani::any();
    let inverted: bool = kani::any();
    if node_id <= 0x7FFF_FFFF {
        let lit = AigLit::make(node_id, inverted);
        assert_eq!(lit.var(), node_id);
        assert_eq!(lit.is_compl(), inverted);
        assert_eq!(lit.not().var(), node_id);
        assert_eq!(lit.not().is_compl(), !inverted);
        assert_eq!(lit.not().not(), lit);
    }
}

#[kani::proof]
fn kani_and_simplify_const_and_annihilation() {
    let x_id: u32 = kani::any();
    let inv: bool = kani::any();
    if x_id <= 0x7FFF_FFFF {
        let x = AigLit::make(x_id, inv);
        assert_eq!(simplify_and_const(AigLit::CONST0, x), Some(AigLit::CONST0));
        assert_eq!(simplify_and_const(x, AigLit::CONST0), Some(AigLit::CONST0));
        assert_eq!(simplify_and_const(x, x.not()), Some(AigLit::CONST0));
        assert_eq!(simplify_and_const(AigLit::CONST1, x), Some(x));
        assert_eq!(simplify_and_const(x, AigLit::CONST1), Some(x));
    }
}

#[kani::proof]
fn kani_lut_k_bounds_and_init_bits() {
    let k: usize = kani::any();
    if is_valid_lut_k(k) {
        assert!(k >= MIN_LUT_K && k <= MAX_LUT_K);
        assert!((1usize << k) <= 64);
    }
}

#[kani::proof]
fn kani_dsp48_tile_count_no_overflow() {
    let a: u16 = kani::any();
    let b: u16 = kani::any();
    let acc: u16 = kani::any();
    if let Ok(slices) = dsp48_tile_count(a, b, acc) {
        assert!(a > 0 && b > 0 && acc > 0);
        assert!(slices >= 1);
    }
}

#[kani::proof]
fn kani_bram_kind_classification_monotonic() {
    let addr_w: u16 = kani::any();
    let data_w: u16 = kani::any();
    if let Ok((kind, tiles)) = classify_bram(addr_w, data_w) {
        let bits = (1u64 << addr_w) * (data_w as u64);
        assert!(tiles >= 1);
        match kind {
            BramKind::LutRam => assert!(bits <= LUTRAM_MAX_BITS && tiles == 1),
            BramKind::Bram18k => {
                assert!(bits > LUTRAM_MAX_BITS && bits <= BRAM18K_MAX_BITS && tiles == 1);
            }
            BramKind::Bram36k => assert!(bits > BRAM18K_MAX_BITS),
        }
    }
}

#[kani::proof]
fn kani_synth_stats_pack_roundtrip() {
    let failed: bool = kani::any();
    let jobs: u32 = kani::any();
    let word = pack_stats(failed, jobs);
    let (f2, j2) = unpack_stats(word);
    assert_eq!(f2, failed);
    assert_eq!(j2, jobs);
}
