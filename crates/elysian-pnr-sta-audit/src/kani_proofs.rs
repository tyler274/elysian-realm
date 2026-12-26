//! Zero-`kani::assume` bounded model-checking proofs for `elysian-pnr-sta-audit`.

use crate::dfx_audit::is_dfx_frame_write_allowed;
use crate::placement_audit::is_placement_cell_valid;
use crate::routing_audit::is_route_segment_valid;
use crate::solver_audit::{MAX_BMC_DEPTH, MAX_SOLVER_CLAUSES, is_bmc_and_miter_valid};

#[kani::proof]
fn kani_placement_cell_never_escapes_die_or_moves_fixed() {
    let x: u32 = kani::any();
    let y: u32 = kani::any();
    let w: u32 = kani::any();
    let h: u32 = kani::any();
    let dw: u32 = kani::any();
    let dh: u32 = kani::any();
    let rs: u16 = kani::any();
    let as_: u16 = kani::any();
    let fixed: bool = kani::any();
    let fx: u32 = kani::any();
    let fy: u32 = kani::any();
    let used: u32 = kani::any();
    let max_c: u32 = kani::any();

    if is_placement_cell_valid(x, y, w, h, dw, dh, rs, as_, fixed, fx, fy, used, max_c) {
        assert!(w > 0 && h > 0);
        assert_eq!(rs, as_);
        assert!(!fixed || (x == fx && y == fy));
        assert!(used <= max_c);
        assert!(x.checked_add(w).unwrap() <= dw);
        assert!(y.checked_add(h).unwrap() <= dh);
    }
}

#[kani::proof]
fn kani_route_segment_no_loop_oob_drc_or_clock_leak() {
    let src: u32 = kani::any();
    let dst: u32 = kani::any();
    let idx: u32 = kani::any();
    let cnt: u32 = kani::any();
    let clk_n: bool = kani::any();
    let clk_t: bool = kani::any();
    let drc: bool = kani::any();

    if is_route_segment_valid(src, dst, idx, cnt, clk_n, clk_t, drc) {
        assert_ne!(src, dst);
        assert!(idx < cnt);
        assert!(drc);
        assert_eq!(clk_n, clk_t);
    }
}

#[kani::proof]
fn kani_dfx_frame_write_never_corrupts_static_or_wraps() {
    let rp: u32 = kani::any();
    let caller: u32 = kani::any();
    let lock: bool = kani::any();
    let touch_static: bool = kani::any();
    let pploc: bool = kani::any();
    let base: u64 = kani::any();
    let count: u64 = kani::any();
    let target: u64 = kani::any();
    let wlen: u64 = kani::any();

    if is_dfx_frame_write_allowed(
        rp,
        caller,
        lock,
        touch_static,
        pploc,
        base,
        count,
        target,
        wlen,
    ) {
        assert!(lock);
        assert!(!touch_static);
        assert!(count > 0 && wlen > 0);
        assert!(rp == caller || pploc);
        assert!(target >= base);
        let r_end = base.checked_add(count).unwrap();
        let w_end = target.checked_add(wlen).unwrap();
        assert!(w_end <= r_end);
    }
}

#[kani::proof]
fn kani_bmc_and_miter_bounded_and_matched() {
    let vars: u32 = kani::any();
    let clauses: u32 = kani::any();
    let depth: u32 = kani::any();
    let si: u32 = kani::any();
    let ii: u32 = kani::any();
    let so: u32 = kani::any();
    let io: u32 = kani::any();

    if is_bmc_and_miter_valid(vars, clauses, depth, si, ii, so, io) {
        assert!(vars > 0);
        assert!(clauses > 0 && clauses <= MAX_SOLVER_CLAUSES);
        assert!(depth > 0 && depth <= MAX_BMC_DEPTH);
        assert_eq!(si, ii);
        assert_eq!(so, io);
        assert!(so > 0);
    }
}
