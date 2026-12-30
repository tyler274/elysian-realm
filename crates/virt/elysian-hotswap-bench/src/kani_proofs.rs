//! Zero-`kani::assume` Kani proofs for `elysian-hotswap-bench` (`DAB-1431`).

use crate::quiesce::{
    SUB_MS_BUDGET_NS, SUB_MS_BUDGET_US, is_within_sub_ms_budget_ns, is_within_sub_ms_budget_us,
};
use crate::uutils_diff::{MAX_PARITY_BPS, parity_bps};

#[kani::proof]
fn kani_sub_ms_budget_exact() {
    let ns: u64 = kani::any();
    let us: u64 = kani::any();
    assert_eq!(is_within_sub_ms_budget_ns(ns), ns <= SUB_MS_BUDGET_NS);
    assert_eq!(is_within_sub_ms_budget_us(us), us <= SUB_MS_BUDGET_US);
}

#[kani::proof]
fn kani_parity_bps_bounded_and_no_overflow() {
    let passed: u16 = kani::any();
    let total: u16 = kani::any();
    let bps = parity_bps(u64::from(passed), u64::from(total));
    assert!(bps <= MAX_PARITY_BPS);
    if total == 0 || passed > total {
        assert_eq!(bps, 0);
    } else if passed == total {
        assert_eq!(bps, MAX_PARITY_BPS);
    }
    // Boundary checks near u64::MAX (unbounded forall nat proved in Verus).
    assert_eq!(parity_bps(u64::MAX, u64::MAX), MAX_PARITY_BPS);
    assert_eq!(parity_bps(u64::MAX, 0), 0);
    assert_eq!(parity_bps(u64::MAX, u64::MAX - 1), 0);
}
