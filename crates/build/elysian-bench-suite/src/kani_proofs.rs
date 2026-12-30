//! Zero-`kani::assume` bounded model-checking proofs for `elysian-bench-suite`.

use crate::allocator::{has_zero_leak, metadata_overhead_bps};
use crate::linker::check_linker_ratchet;
use crate::workload::{BPS_SCALE, is_within_regression_budget};

#[kani::proof]
fn kani_zero_leak_requires_exact_count_and_byte_balance() {
    let alloc_c: u64 = kani::any();
    let free_c: u64 = kani::any();
    let alloc_b: u64 = kani::any();
    let free_b: u64 = kani::any();

    let ok = has_zero_leak(alloc_c, free_c, alloc_b, free_b);
    assert!(ok == (alloc_c == free_c && alloc_b == free_b));
}

#[kani::proof]
fn kani_metadata_overhead_bounded_and_fail_closed() {
    // Full unbounded quotient is proved for all `nat` in Verus; Kani checks
    // compiled Rust logic across full `u16` ranges with zero `kani::assume`.
    let meta = u64::from(kani::any::<u16>());
    let rss = u64::from(kani::any::<u16>());

    match metadata_overhead_bps(meta, rss) {
        None => {
            assert!(rss == 0 || meta > rss);
        }
        Some(bps) => {
            assert!(rss > 0 && meta <= rss);
            assert!(bps <= BPS_SCALE);
        }
    }
}

#[kani::proof]
fn kani_regression_budget_fail_closed_and_reflexive() {
    let elyos = u64::from(kani::any::<u16>());
    let linux = u64::from(kani::any::<u16>());
    let max_bps = u64::from(kani::any::<u16>());

    let ok = is_within_regression_budget(elyos, linux, max_bps);
    if elyos == 0 || linux == 0 {
        assert!(!ok);
    } else if elyos <= linux {
        assert!(ok);
    }
}

#[kani::proof]
fn kani_linker_ratchet_matches_regression_budget() {
    let cur = u64::from(kani::any::<u16>());
    let base = u64::from(kani::any::<u16>());
    let max_bps = u64::from(kani::any::<u16>());

    assert!(
        check_linker_ratchet(cur, base, max_bps) == is_within_regression_budget(cur, base, max_bps)
    );
}
