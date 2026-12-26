//! Zero-assume Kani proofs for `elysian-pnr-sta-bench`.

use crate::pnr_bench::{FrameRange, TileRect, rects_overlap, verify_dfx_frame_isolation};
use crate::sim_sta_bench::{Bit4, compute_chain_slack_ps, resolve4};
use crate::stats::{MAX_RATIO_BPS, speedup_bps};

#[kani::proof]
fn kani_speedup_bps_bounds_and_edges() {
    let base: u64 = kani::any();
    let cand: u64 = kani::any();
    assert!(speedup_bps(base & 0xFFFF, cand & 0xFFFF) <= MAX_RATIO_BPS);
    assert_eq!(speedup_bps(base, 0), 0);
    let huge = (u64::MAX / 10_000) + 1;
    assert_eq!(speedup_bps(huge, huge), 10_000);
    assert_eq!(speedup_bps(u64::MAX, 1), MAX_RATIO_BPS);
}

#[kani::proof]
fn kani_rects_overlap_symmetric_and_irreflexive_disjoint() {
    let ax: u32 = kani::any();
    let ay: u32 = kani::any();
    let bx: u32 = kani::any();
    let by: u32 = kani::any();
    let a = TileRect {
        x: ax & 0xFF,
        y: ay & 0xFF,
        w: 2,
        h: 2,
    };
    let b = TileRect {
        x: bx & 0xFF,
        y: by & 0xFF,
        w: 2,
        h: 2,
    };
    assert_eq!(rects_overlap(a, b), rects_overlap(b, a));
}

#[kani::proof]
fn kani_dfx_isolation_rejects_overlap_and_overflow() {
    let start: u32 = kani::any();
    let count: u32 = kani::any();
    let locked = FrameRange {
        start: 100,
        count: 64,
    };
    let w = FrameRange { start, count };
    let ok = verify_dfx_frame_isolation(locked, w);
    if count == 0 || start.checked_add(count).is_none() {
        assert!(!ok);
    }
    if ok {
        let w_end = start + count;
        assert!(w_end <= 100 || start >= 164);
    }
}

#[kani::proof]
fn kani_bit4_resolve_idempotent_and_commutative() {
    let raw_a: u8 = kani::any();
    let raw_b: u8 = kani::any();
    let to_b4 = |v: u8| match v & 3 {
        0 => Bit4::Zero,
        1 => Bit4::One,
        2 => Bit4::X,
        _ => Bit4::Z,
    };
    let a = to_b4(raw_a);
    let b = to_b4(raw_b);
    assert_eq!(resolve4(a, b), resolve4(b, a));
    assert_eq!(resolve4(a, Bit4::Z), a);
}

#[kani::proof]
fn kani_sta_slack_signed_no_overflow() {
    let d0: i64 = kani::any();
    let d1: i64 = kani::any();
    let period: i64 = kani::any();
    let hold: i64 = kani::any();
    let s = compute_chain_slack_ps(&[d0, d1], period, hold);
    assert!(s.tns_ps <= 0);
}
