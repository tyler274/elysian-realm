//! Zero-`kani::assume` Kani harnesses for `elysian-sass-opt`.

use crate::dead_scoreboard::strip_dead_barriers_mask;
use crate::imad_fold::fold_imad_const;
use crate::latch::{pack_opt_latch, unpack_opt_latch};
use crate::pred_select::eval_pred_pair;

#[kani::proof]
fn kani_dead_barrier_mask_subset() {
    let written: u8 = kani::any();
    let waited: u8 = kani::any();
    let live = strip_dead_barriers_mask(written, waited);
    assert_eq!(live & !0x3f, 0);
    assert_eq!(live & !written, 0);
    assert_eq!(live & !waited, 0);
    assert_eq!(strip_dead_barriers_mask(live, waited), live);
}

#[kani::proof]
fn kani_fold_imad_const_exact() {
    let a: i32 = kani::any();
    let b: i32 = kani::any();
    let c: i32 = kani::any();
    assert_eq!(fold_imad_const(a, b, c), a.wrapping_mul(b).wrapping_add(c));
    assert_eq!(fold_imad_const(a, 0, c), c);
    assert_eq!(fold_imad_const(0, b, c), c);
    assert_eq!(fold_imad_const(a, 1, 0), a);
}

#[kani::proof]
fn kani_pred_select_equivalence() {
    let pred: bool = kani::any();
    let a: i32 = kani::any();
    let b: i32 = kani::any();
    assert_eq!(eval_pred_pair(pred, a, b), eval_pred_pair(!pred, b, a));
    assert_eq!(eval_pred_pair(pred, a, a), a);
}

#[kani::proof]
fn kani_opt_latch_fault_absorbing() {
    let faulted: bool = kani::any();
    let count: u32 = kani::any();
    let packed = pack_opt_latch(faulted, count);
    assert_eq!(unpack_opt_latch(packed), (faulted, count));
    if faulted {
        let next = pack_opt_latch(true, count.saturating_add(1));
        assert!(unpack_opt_latch(next).0);
    }
}
