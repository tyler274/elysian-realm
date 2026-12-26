//! Zero-assume Kani bounded model-checking harnesses for `elysian-fpga-eda-bench`.

use crate::broker_bench::{
    AccelDesc, MAX_ACCEL_DESC_LEN, POISON_U32, POISON_U64, PrSlotState, decode_accel_desc_le,
    encode_accel_desc_le, is_valid_pr_transition,
};
use crate::eda_bench::{AigGraph, LIT_FALSE, LIT_TRUE};
use crate::stats::{MAX_RATIO_BPS, speedup_bps};

#[kani::proof]
fn kani_speedup_bps_bounded_no_panic() {
    let base: u64 = kani::any();
    let cand: u64 = kani::any();
    // Bound inputs to avoid CBMC 6.11 u128 symbolic division SIGFPE while also
    // exercising the zero-divisor and overflow-saturation branches explicitly.
    let small_base = base & 0xFFFF;
    let small_cand = cand & 0xFFFF;
    let r = speedup_bps(small_base, small_cand);
    assert!(r <= MAX_RATIO_BPS);
    assert_eq!(speedup_bps(base, 0), 0);
    assert_eq!(speedup_bps(u64::MAX, 1), MAX_RATIO_BPS);
}

#[kani::proof]
fn kani_pr_fault_absorbing() {
    let raw_to: u8 = kani::any();
    let to = match raw_to % 6 {
        0 => PrSlotState::Idle,
        1 => PrSlotState::Reserved,
        2 => PrSlotState::Decoupled,
        3 => PrSlotState::Programming,
        4 => PrSlotState::Operating,
        _ => PrSlotState::Faulted,
    };
    assert!(!is_valid_pr_transition(PrSlotState::Faulted, to));
}

#[kani::proof]
fn kani_accel_desc_roundtrip_and_poison() {
    let opcode: u16 = kani::any();
    let flags: u16 = kani::any();
    let epoch: u32 = kani::any();
    let page_idx: u16 = kani::any();
    let byte_len: u32 = kani::any();
    let iova = ((page_idx as u64) + 1) << 12;
    let desc = AccelDesc {
        opcode,
        flags,
        epoch,
        iova,
        byte_len,
        reserved: 0,
    };
    let wire = encode_accel_desc_le(desc);
    let dec = decode_accel_desc_le(&wire);
    if epoch == POISON_U32
        || byte_len == 0
        || byte_len == POISON_U32
        || byte_len > MAX_ACCEL_DESC_LEN
    {
        assert!(dec.is_none());
    } else {
        assert_eq!(dec, Some(desc));
    }
    let poison_iova = AccelDesc {
        iova: POISON_U64,
        ..desc
    };
    assert!(decode_accel_desc_le(&encode_accel_desc_le(poison_iova)).is_none());
}

#[kani::proof]
fn kani_aig_const_fold_bounded() {
    let mut g = AigGraph::new(2).expect("valid");
    let a = g.input_lit(0).expect("a");
    assert_eq!(g.add_and(a, LIT_FALSE), Some(LIT_FALSE));
    assert_eq!(g.add_and(a, LIT_TRUE), Some(a));
    assert_eq!(g.add_and(a, a), Some(a));
    assert_eq!(g.add_and(a, AigGraph::neg(a)), Some(LIT_FALSE));
    assert_eq!(g.and_count(), 0);
}
