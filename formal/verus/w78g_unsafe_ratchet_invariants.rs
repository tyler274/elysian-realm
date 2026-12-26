use vstd::prelude::*;

verus! {

/// Models whether a crate violates its monotonic unsafe-code ratchet ceiling.
spec fn crate_metric_ok(actual: u64, limit: u64) -> bool {
    actual <= limit
}

/// Models pure-safe crate enforcement: a crate marked `require_forbid` must retain
/// `#![forbid(unsafe_code)]` on every target root and contain zero unsafe items.
spec fn pure_safe_ok(require_forbid: bool, all_targets_forbid: bool, unsafe_items: u64) -> bool {
    !require_forbid || (all_targets_forbid && unsafe_items == 0)
}

/// Models fail-closed admission of a newly discovered crate not present in the baseline.
spec fn new_crate_ok(all_targets_forbid: bool, unsafe_items: u64) -> bool {
    all_targets_forbid && unsafe_items == 0
}

/// Combined ratchet acceptance predicate for one known crate across all seven tracked counters.
spec fn known_crate_accepted(
    require_forbid: bool,
    all_targets_forbid: bool,
    a_blk: u64,
    l_blk: u64,
    a_fn: u64,
    l_fn: u64,
    a_imp: u64,
    l_imp: u64,
    a_tr: u64,
    l_tr: u64,
    a_ext: u64,
    l_ext: u64,
    a_ln: u64,
    l_ln: u64,
    a_ns: u64,
    l_ns: u64,
) -> bool {
    let total_items = a_blk as int + a_fn as int + a_imp as int + a_tr as int + a_ext as int;
    (!require_forbid || (all_targets_forbid && total_items == 0))
        && crate_metric_ok(a_blk, l_blk)
        && crate_metric_ok(a_fn, l_fn)
        && crate_metric_ok(a_imp, l_imp)
        && crate_metric_ok(a_tr, l_tr)
        && crate_metric_ok(a_ext, l_ext)
        && crate_metric_ok(a_ln, l_ln)
        && crate_metric_ok(a_ns, l_ns)
}

/// Models saturating total item addition matching `CrateStats::total_items`.
spec fn sat_add(a: u64, b: u64) -> u64 {
    if a as int + b as int > u64::MAX as int {
        u64::MAX
    } else {
        (a + b) as u64
    }
}

proof fn lemma_metric_reflexive(x: u64)
    ensures
        crate_metric_ok(x, x),
{
}

proof fn lemma_metric_transitive(a: u64, b: u64, c: u64)
    requires
        crate_metric_ok(a, b),
        crate_metric_ok(b, c),
    ensures
        crate_metric_ok(a, c),
{
}

proof fn lemma_metric_strict_increase_rejected(actual: u64, limit: u64)
    requires
        actual > limit,
    ensures
        !crate_metric_ok(actual, limit),
{
}

proof fn lemma_forbid_drop_rejected(unsafe_items: u64)
    ensures
        !pure_safe_ok(true, false, unsafe_items),
{
}

proof fn lemma_pure_safe_nonzero_unsafe_rejected(all_targets_forbid: bool, unsafe_items: u64)
    requires
        unsafe_items > 0,
    ensures
        !pure_safe_ok(true, all_targets_forbid, unsafe_items),
{
}

proof fn lemma_pure_safe_clean_accepted()
    ensures
        pure_safe_ok(true, true, 0),
{
}

proof fn lemma_new_crate_requires_forbid(unsafe_items: u64)
    ensures
        !new_crate_ok(false, unsafe_items),
{
}

proof fn lemma_new_crate_requires_zero_unsafe(all_targets_forbid: bool, unsafe_items: u64)
    requires
        unsafe_items > 0,
    ensures
        !new_crate_ok(all_targets_forbid, unsafe_items),
{
}

proof fn lemma_known_crate_block_growth_rejected(
    require_forbid: bool,
    all_targets_forbid: bool,
    a_blk: u64,
    l_blk: u64,
    a_fn: u64,
    l_fn: u64,
    a_imp: u64,
    l_imp: u64,
    a_tr: u64,
    l_tr: u64,
    a_ext: u64,
    l_ext: u64,
    a_ln: u64,
    l_ln: u64,
    a_ns: u64,
    l_ns: u64,
)
    requires
        a_blk > l_blk,
    ensures
        !known_crate_accepted(
            require_forbid, all_targets_forbid,
            a_blk, l_blk, a_fn, l_fn, a_imp, l_imp,
            a_tr, l_tr, a_ext, l_ext, a_ln, l_ln, a_ns, l_ns,
        ),
{
}

proof fn lemma_known_crate_missing_safety_growth_rejected(
    require_forbid: bool,
    all_targets_forbid: bool,
    a_blk: u64,
    l_blk: u64,
    a_fn: u64,
    l_fn: u64,
    a_imp: u64,
    l_imp: u64,
    a_tr: u64,
    l_tr: u64,
    a_ext: u64,
    l_ext: u64,
    a_ln: u64,
    l_ln: u64,
    a_ns: u64,
    l_ns: u64,
)
    requires
        a_ns > l_ns,
    ensures
        !known_crate_accepted(
            require_forbid, all_targets_forbid,
            a_blk, l_blk, a_fn, l_fn, a_imp, l_imp,
            a_tr, l_tr, a_ext, l_ext, a_ln, l_ln, a_ns, l_ns,
        ),
{
}

proof fn lemma_ratchet_tightening_preserves_rejection(
    actual: u64,
    old_limit: u64,
    new_limit: u64,
)
    requires
        new_limit <= old_limit,
        !crate_metric_ok(actual, old_limit),
    ensures
        !crate_metric_ok(actual, new_limit),
{
}

proof fn lemma_sat_add_monotone_no_wrap(a: u64, b: u64)
    ensures
        sat_add(a, b) >= a,
        sat_add(a, b) >= b,
        a as int + b as int <= u64::MAX as int ==> sat_add(a, b) as int == a as int + b as int,
{
}

} // verus!

fn main() {}
