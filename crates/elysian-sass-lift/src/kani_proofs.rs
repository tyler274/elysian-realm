//! Zero-assume Kani bounded model-checking proofs for `elysian-sass-lift`.

use crate::cfg::check_structured_depth_push;
use crate::spirv_emit::{encode_op, encode_spirv_header};
use crate::ssa::{check_bda_offset, check_workgroup_offset};
use crate::{
    MAX_STRUCTURED_CFG_DEPTH, MAX_WORKGROUP_BYTES, SPIRV_GENERATOR_ELYSIA, SPIRV_MAGIC,
    SPIRV_VERSION_1_6,
};

#[kani::proof]
fn verify_structured_depth_bound() {
    let depth: u32 = kani::any();
    match check_structured_depth_push(depth) {
        Some(next) => {
            assert!(depth < MAX_STRUCTURED_CFG_DEPTH);
            assert_eq!(next, depth + 1);
            assert!(next <= MAX_STRUCTURED_CFG_DEPTH);
        }
        None => {
            assert!(depth >= MAX_STRUCTURED_CFG_DEPTH);
        }
    }
}

#[kani::proof]
fn verify_workgroup_bounds_checked() {
    let offset: u32 = kani::any();
    let shared_bytes: u32 = kani::any();
    if check_workgroup_offset(offset, shared_bytes) {
        assert!(shared_bytes > 0);
        assert!(shared_bytes <= MAX_WORKGROUP_BYTES);
        assert!(shared_bytes % 4 == 0);
        assert!(offset % 4 == 0);
        assert!(offset.checked_add(4).is_some());
        assert!(offset + 4 <= shared_bytes);
    }
}

#[kani::proof]
fn verify_bda_alignment_and_bounds() {
    let offset: u64 = kani::any();
    let bound_bytes: u64 = kani::any();
    if check_bda_offset(offset, bound_bytes) {
        assert!(offset % 4 == 0);
        assert!(offset.checked_add(4).is_some());
        assert!(offset + 4 <= bound_bytes);
    }
}

#[kani::proof]
fn verify_spirv_header_encoding() {
    let bound: u32 = kani::any();
    let hdr = encode_spirv_header(bound);
    assert_eq!(hdr[0], SPIRV_MAGIC);
    assert_eq!(hdr[1], SPIRV_VERSION_1_6);
    assert_eq!(hdr[2], SPIRV_GENERATOR_ELYSIA);
    assert_eq!(hdr[3], bound);
    assert_eq!(hdr[4], 0);
}

#[kani::proof]
fn verify_opcode_word_count_encoding() {
    let wc: u16 = kani::any();
    let op: u16 = kani::any();
    let word = encode_op(wc, op);
    assert_eq!((word >> 16) as u16, wc);
    assert_eq!((word & 0xffff) as u16, op);
}

#[kani::proof]
fn verify_constants_match_contract() {
    assert_eq!(MAX_STRUCTURED_CFG_DEPTH, 64);
    assert_eq!(SPIRV_MAGIC, 0x0723_0203);
    assert_eq!(SPIRV_VERSION_1_6, 0x0001_0600);
    assert_eq!(SPIRV_GENERATOR_ELYSIA, 0x454C_5953);
}
